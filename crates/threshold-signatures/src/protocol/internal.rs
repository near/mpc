//! This module exists to provide internal utilities to construct protocols.
//!
//! The [`Protocol`] protocol interface is designed to be easy for outside consumers of the library to use.
//! Internally, we implement protocols by creating a state machine, which can switch between
//! the different states.
//!
//! Writing such a state machine by hand is extremely tedious. You'd need to create logic
//! to buffer messages for different rounds, and to wait for new messages to arrive.
//! This kind of mixing of state machine logic around networking and cryptography is also
//! very error prone, and makes the resulting code harder to understand.
//!
//! Thankfully, Rust already has a great tool for writing state machines: **async**!
//!
//! This module is about creating async utilities, and then providing a way to convert
//! a future created with async/await, which is just a state machine, into an instance
//! of the protocol interface.
//!
//! The basic idea is that you write your protocol using async await, with async functions
//! for sending and receiving messages.
//!
//! The tricky part is coordinating which round messages belong to.
//! The basic idea here is to use *waitpoints*. Each waitpoint represents a distinct point
//! in the protocol. This is sort of like rounds, except that waitpoints don't necessarily
//! have to follow each other sequentially. For example, you can send on waitpoint A,
//! and then on waitpoint B, without first waiting to receive messages from waitpoint A.
//! This kind of decomposition can lead to better performance, and better matches what the
//! dependencies between messages in the protocol actually are.
//!
//! We also need a good way to handle concurrent composition of protocols.
//! This is mainly useful for some more advanced protocols, like triple generation, where we might
//! want to run multiple two-party protocols in parallel across an entire group of participants.
//! To do this, we also need some notion of channel in addition to waitpoints, and the ability
//! to have distinct channels to communicate on.
//!
//! We have two basic kinds of channels: channels which are intended to be shared to communicate
//! to all other participants, and channels which are supposed to be used for two-party
//! protocols. The two kinds won't conflict with each other. Given a channel, we can
//! also get new unique *children* channels, whose children will also be unique.
//!
//! One paramount thing about the identification system for channels is that both parties
//! agree on what the identifier for the channels in each part of the protocol is.
//! This is why we have to take great care that the identifiers a protocol will produce
//! are deterministic, even in the presence of concurrent tasks.

use super::{Action, MessageData, Participant, Protocol, ProtocolError};
use crate::errors::MessageError;
use futures::future::BoxFuture;
use futures::lock::Mutex;
use futures::task;
use futures::{FutureExt, StreamExt};
use rmp_serde::config::BytesMode;
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::{collections::HashMap, error, future, sync::Arc};

use crate::crypto::constants::NEAR_CHANNEL_TAGS_DOMAIN;

/// Encode an arbitrary serializable with a tag.
pub fn encode_with_tag<T: Serialize>(
    tag: &[u8],
    val: &T,
    bytes_mode: BytesMode,
) -> Result<Vec<u8>, ProtocolError> {
    // Matches rmp_serde's internal default.
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(tag);
    let mut serializer = rmp_serde::Serializer::new(&mut out).with_bytes(bytes_mode);
    val.serialize(&mut serializer)
        .map_err(|_| ProtocolError::ErrorEncoding)?;
    Ok(out)
}

/// Represents a unique tag for a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Hash)]
struct ChannelTag([u8; Self::SIZE]);

impl ChannelTag {
    /// 256 bit tags, enough for 128 bits of collision security, which should be ample.
    const SIZE: usize = 32;
    /// The channel tag for a shared channel.
    ///
    /// This will always yield the same tag, and is intended to be the root for shared channels.
    fn root_shared() -> Self {
        let mut hasher = Sha256::new();
        hasher.update(NEAR_CHANNEL_TAGS_DOMAIN);
        hasher.update(b"root shared");
        let out = hasher.finalize().into();
        Self(out)
    }

    /// The channel tag for a private channel.
    ///
    /// This will always yield the same tag, and is intended to be the root for private channels.
    ///
    /// This tag will depend on the set of participants used; the order they're passed into this
    /// function does not matter.
    fn root_private(p0: Participant, p1: Participant) -> Self {
        // Sort participants, for uniqueness.
        let (p0, p1) = (p0.min(p1), p0.max(p1));

        let mut hasher = Sha256::new();
        hasher.update(NEAR_CHANNEL_TAGS_DOMAIN);
        hasher.update(b"root private");
        hasher.update(b"p0");
        hasher.update(p0.bytes());
        hasher.update(b"p1");
        hasher.update(p1.bytes());

        let out = hasher.finalize().into();
        Self(out)
    }

    /// Get the ith child of this tag.
    ///
    /// Each child has its own "namespace", with its children being distinct.
    ///
    /// Indexed children have a separate namespace from named children.
    fn child(&self, i: u64) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(NEAR_CHANNEL_TAGS_DOMAIN);
        hasher.update(b"parent");
        hasher.update(self.0);
        hasher.update(b"i");
        hasher.update(i.to_le_bytes());
        let out = hasher.finalize().into();
        Self(out)
    }
}

/// A waitpoint inside of a channel.
pub type Waitpoint = u64;

/// A header used to route the message.
///
/// This header has a base channel, a sub channel, and then a final waitpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Hash)]
struct MessageHeader {
    /// Identifying the channel.
    channel: ChannelTag,
    /// Identifying the specific waitpoint.
    waitpoint: Waitpoint,
}

impl MessageHeader {
    /// The number of bytes in this encoding.
    const LEN: usize = ChannelTag::SIZE + 8;

    fn new(channel: ChannelTag) -> Self {
        Self {
            channel,
            waitpoint: 0,
        }
    }

    fn to_bytes(self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];

        out[..ChannelTag::SIZE].copy_from_slice(&self.channel.0);
        out[ChannelTag::SIZE..].copy_from_slice(&self.waitpoint.to_le_bytes());

        out
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (data, _) = bytes.split_at_checked(Self::LEN)?;
        let (tag_part, wait_part) = data.split_at(ChannelTag::SIZE);
        Some(Self {
            channel: ChannelTag(tag_part.try_into().ok()?),
            waitpoint: u64::from_le_bytes(wait_part.try_into().ok()?),
        })
    }

    /// Returns a new header with the waitpoint modified.
    fn with_waitpoint(&self, waitpoint: Waitpoint) -> Self {
        Self {
            channel: self.channel,
            waitpoint,
        }
    }

    /// Modify this header, incrementing the waitpoint.
    fn next_waitpoint(&mut self) -> Waitpoint {
        let out = self.waitpoint;
        self.waitpoint += 1;
        out
    }

    fn child(&self, i: u64) -> Self {
        Self {
            channel: self.channel.child(i),
            waitpoint: 0,
        }
    }
}

/// The waitpoint and payload of `message`, if it was sent on the root [`SharedChannel`].
#[cfg(test)]
pub fn root_shared_channel_payload(message: &[u8]) -> Option<(Waitpoint, &[u8])> {
    let header = MessageHeader::from_bytes(message)?;
    if header.channel != ChannelTag::root_shared() {
        return None;
    }
    Some((header.waitpoint, message.get(MessageHeader::LEN..)?))
}

struct SubMessageQueue {
    sender: futures::channel::mpsc::UnboundedSender<(Participant, MessageData)>,
    receiver: Arc<Mutex<futures::channel::mpsc::UnboundedReceiver<(Participant, MessageData)>>>,
}

impl SubMessageQueue {
    pub fn send(&self, from: Participant, message: MessageData) {
        // This cannot fail because the receiver is also alive.
        self.sender
            .unbounded_send((from, message))
            .expect("unbound_send should not fail");
    }
}

impl Default for SubMessageQueue {
    fn default() -> Self {
        let (sender, receiver) = futures::channel::mpsc::unbounded();
        Self {
            sender,
            receiver: Arc::new(Mutex::new(receiver)),
        }
    }
}

/// A message buffer is a concurrent data structure to buffer messages.
///
/// The idea is that we can put messages, and have them organized according to the
/// header that identifies where in the protocol those messages will be needed.
/// This data structure also provides async functions which allow efficiently
/// waiting until a particular message is available, by using events to sleep tasks
/// until a message for that slot has arrived.
#[derive(Clone)]
struct MessageBuffer {
    messages: Arc<std::sync::Mutex<HashMap<MessageHeader, SubMessageQueue>>>,
    /// `max_entries` represents an upper bound on the number of elements in `messages`
    /// after a correct execution of a protocol.
    /// It does not represent an upper bound when some dishonest party sends spurious messages,
    /// because the `pop` method below might still push messages above that threshold. The actual
    /// maximum would never go above 2 * `max_entries` because `pop` is only called
    /// when the participant waits to receive a message. Honest participants should never
    /// call `pop` more than `max_entries` times, therefore the upper bound above.
    max_entries: usize,
}

impl MessageBuffer {
    fn new(max_entries: usize) -> Self {
        Self {
            messages: Arc::new(std::sync::Mutex::new(HashMap::new())),
            max_entries,
        }
    }

    /// Push a message into this buffer.
    ///
    /// We also need the header for the message, and the participant who sent it.
    /// Returns an error when the buffer is at capacity and the header is unknown.
    fn push(
        &self,
        header: MessageHeader,
        from: Participant,
        message: MessageData,
    ) -> Result<(), MessageError> {
        let mut messages_lock = self.messages.lock().expect("lock should not fail");
        let len = messages_lock.len();
        match messages_lock.entry(header) {
            std::collections::hash_map::Entry::Occupied(entry) => {
                entry.get().send(from, message);
                Ok(())
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                if len < self.max_entries {
                    entry.insert(SubMessageQueue::default()).send(from, message);
                    Ok(())
                } else {
                    Err(MessageError::BufferFull {
                        capacity: self.max_entries,
                    })
                }
            }
        }
    }

    /// Pop a message for a particular header.
    ///
    /// This will block until a message for that header is available. This will
    /// also correctly wake the underlying task when such a message arrives.
    async fn pop(&self, header: MessageHeader) -> (Participant, MessageData) {
        let receiver = {
            let mut messages_lock = self.messages.lock().expect("lock should not fail");
            messages_lock.entry(header).or_default().receiver.clone()
        };
        let mut receiver_lock = receiver.lock().await;
        receiver_lock
            .next()
            .await
            .expect("Reference to sender held")
    }
}

/// Used to represent the different kinds of messages a participant can send.
///
/// This is basically used to communicate between the future and the executor.
#[derive(Debug, Clone)]
pub enum Message {
    Many(MessageData),
    Private(Participant, MessageData),
}

#[derive(Clone)]
pub struct Comms {
    incoming: MessageBuffer,
    outgoing: Arc<std::sync::Mutex<VecDeque<Message>>>,
    /// Set by [`Self::yield_point`] while the protocol future is being polled,
    /// consumed by the executor to distinguish a voluntary pause
    /// ([`Action::Yield`]) from waiting on a message ([`Action::Wait`]).
    yield_requested: Arc<AtomicBool>,
    bytes_mode: BytesMode,
}

impl Comms {
    /// Create a new [`Comms`] with an explicit message-buffer capacity.
    pub fn with_buffer_capacity(max_entries: usize) -> Self {
        Self {
            incoming: MessageBuffer::new(max_entries),
            outgoing: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            yield_requested: Arc::new(AtomicBool::new(false)),
            // Scalars, points and seeds go out as msgpack byte strings rather than one integer
            // per byte. Older peers stay compatible: rmp_serde decodes either a byte string or an
            // integer array wherever it expects a sequence of `u8`.
            bytes_mode: BytesMode::ForceAll,
        }
    }

    /// Lets a test send messages as nodes did before byte strings were the default.
    #[cfg(test)]
    pub fn with_bytes_mode(mut self, bytes_mode: BytesMode) -> Self {
        self.bytes_mode = bytes_mode;
        self
    }

    /// Pause the protocol so the executor's caller can run other tasks.
    ///
    /// The suspension must self-wake: nested executors like the
    /// [`FuturesUnordered`](futures::stream::FuturesUnordered) behind `try_join_all` only re-poll children whose
    /// waker fired, so a plain pending return would never be polled again.
    pub(crate) async fn yield_point(&self) {
        self.yield_requested.store(true, Ordering::Relaxed);
        let mut yielded = false;
        future::poll_fn(move |cx| {
            if yielded {
                Poll::Ready(())
            } else {
                yielded = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;
    }

    /// Consume a pending yield request, returning whether one was set.
    fn take_yield_request(&self) -> bool {
        self.yield_requested.swap(false, Ordering::Relaxed)
    }

    fn outgoing(&self) -> Option<Message> {
        let mut outgoing_lock = self.outgoing.lock().expect("lock should not fail");
        outgoing_lock.pop_front()
    }

    fn push_message(&self, from: Participant, message: MessageData) -> Result<(), MessageError> {
        if message.len() < MessageHeader::LEN {
            return Err(MessageError::TooShort {
                len: message.len(),
                min: MessageHeader::LEN,
            });
        }

        let Some(header) = MessageHeader::from_bytes(&message) else {
            return Err(MessageError::InvalidHeader);
        };

        self.incoming.push(header, from, message)
    }

    fn send_raw(&self, data: Message) {
        self.outgoing
            .lock()
            .expect("lock should not fail")
            .push_back(data);
    }

    /// (Indicate that you want to) send a message to everybody else.
    fn send_many<T: Serialize>(
        &self,
        header: MessageHeader,
        data: &T,
    ) -> Result<(), ProtocolError> {
        let header_bytes = header.to_bytes();
        let message_data = encode_with_tag(&header_bytes, data, self.bytes_mode)?;
        self.send_raw(Message::Many(message_data));
        Ok(())
    }

    /// (Indicate that you want to) send a message privately to someone.
    fn send_private<T: Serialize>(
        &self,
        header: MessageHeader,
        to: Participant,
        data: &T,
    ) -> Result<(), ProtocolError> {
        let header_bytes = header.to_bytes();
        let message_data = encode_with_tag(&header_bytes, data, self.bytes_mode)?;
        self.send_raw(Message::Private(to, message_data));
        Ok(())
    }

    async fn recv<T: DeserializeOwned>(
        &self,
        header: MessageHeader,
    ) -> Result<(Participant, T), ProtocolError> {
        let (from, data) = self.incoming.pop(header).await;
        let message_data = data.get(MessageHeader::LEN..).ok_or_else(|| {
            ProtocolError::DeserializationError("Failed to deserialize message data".to_string())
        })?;
        let decoded: Result<T, Box<dyn error::Error + Send + Sync>> =
            rmp_serde::decode::from_slice(message_data).map_err(std::convert::Into::into);
        Ok((from, decoded?))
    }

    pub fn private_channel(&self, from: Participant, to: Participant) -> PrivateChannel {
        PrivateChannel::new(self.clone(), from, to)
    }

    pub fn shared_channel(&self) -> SharedChannel {
        SharedChannel::new(self.clone())
    }

    /// Returns the number of distinct `(ChannelTag, Waitpoint)` entries
    /// currently stored in the message buffer.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn buffer_len(&self) -> usize {
        self.incoming
            .messages
            .lock()
            .expect("lock should not fail")
            .len()
    }
}

/// Represents a shared channel.
pub struct SharedChannel {
    header: MessageHeader,
    comms: Comms,
}

impl SharedChannel {
    fn new(comms: Comms) -> Self {
        Self {
            comms,
            header: MessageHeader::new(ChannelTag::root_shared()),
        }
    }

    /// Get the next available waitpoint on this channel.
    pub fn next_waitpoint(&mut self) -> Waitpoint {
        self.header.next_waitpoint()
    }

    pub fn send_many<T: Serialize>(
        &self,
        waitpoint: Waitpoint,
        data: &T,
    ) -> Result<(), ProtocolError> {
        self.comms
            .send_many(self.header.with_waitpoint(waitpoint), data)?;
        Ok(())
    }

    pub fn send_private<T: Serialize>(
        &self,
        waitpoint: Waitpoint,
        to: Participant,
        data: &T,
    ) -> Result<(), ProtocolError> {
        self.comms
            .send_private(self.header.with_waitpoint(waitpoint), to, data)?;
        Ok(())
    }

    pub async fn recv<T: DeserializeOwned>(
        &self,
        waitpoint: Waitpoint,
    ) -> Result<(Participant, T), ProtocolError> {
        self.comms.recv(self.header.with_waitpoint(waitpoint)).await
    }

    /// Pause the protocol, letting the executor's caller run other tasks.
    ///
    /// Call this between expensive computations so a single
    /// [`Protocol::poke`] does not hog the caller's thread.
    pub async fn yield_point(&self) {
        self.comms.yield_point().await;
    }
}

/// Represents a private channel.
///
/// This can be seen as a separate "namespace" for [`SharedChannel`].
pub struct PrivateChannel {
    header: MessageHeader,
    pub(crate) to: Participant,
    comms: Comms,
}

impl PrivateChannel {
    fn new(comms: Comms, from: Participant, to: Participant) -> Self {
        Self {
            comms,
            to,
            header: MessageHeader::new(ChannelTag::root_private(from, to)),
        }
    }

    pub fn child(&self, i: u64) -> Self {
        Self {
            comms: self.comms.clone(),
            to: self.to,
            header: self.header.child(i),
        }
    }

    pub fn next_waitpoint(&mut self) -> Waitpoint {
        self.header.next_waitpoint()
    }

    pub fn send<T: Serialize>(&self, waitpoint: Waitpoint, data: &T) -> Result<(), ProtocolError> {
        self.comms
            .send_private(self.header.with_waitpoint(waitpoint), self.to, data)?;
        Ok(())
    }

    pub async fn recv<T: DeserializeOwned>(
        &self,
        waitpoint: Waitpoint,
    ) -> Result<T, ProtocolError> {
        loop {
            let (from, data) = self
                .comms
                .recv(self.header.with_waitpoint(waitpoint))
                .await?;
            if from != self.to {
                self.comms.yield_point().await;
                continue;
            }
            return Ok(data);
        }
    }

    /// Pause the protocol, letting the executor's caller run other tasks.
    ///
    /// Call this between expensive computations so a single
    /// [`Protocol::poke`] does not hog the caller's thread.
    pub async fn yield_point(&self) {
        self.comms.yield_point().await;
    }
}

/// This struct will convert a future into a protocol.
struct ProtocolExecutor<T> {
    comms: Comms,
    fut: Option<BoxFuture<'static, Result<T, ProtocolError>>>,
    result: Option<Result<T, ProtocolError>>,
}

impl<T: Send> ProtocolExecutor<T> {
    fn new(
        comms: Comms,
        fut: impl Future<Output = Result<T, ProtocolError>> + Send + 'static,
    ) -> Self {
        Self {
            comms,
            fut: Some(fut.boxed()),
            result: None,
        }
    }
}

impl<T> Protocol for ProtocolExecutor<T> {
    type Output = T;

    fn poke(&mut self) -> Result<Action<Self::Output>, ProtocolError> {
        let mut polled_once_already = false;
        loop {
            // If there's outgoing messages, request to send them. Checked before a pending
            // yield request, so messages queued before a yield point reach the network first.
            if let Some(outgoing) = self.comms.outgoing() {
                return Ok(match outgoing {
                    Message::Many(m) => Action::SendMany(m),
                    Message::Private(to, m) => Action::SendPrivate(to, m),
                });
            }
            // If we already have a return result, return it. A completed protocol trumps a
            // yield request from a concurrent sub-task, so drop any stale request.
            if let Some(result) = self.result.take() {
                self.comms.take_yield_request();
                return Ok(Action::Return(result?));
            }
            // If the last poll suspended at a yield point, surface it. Must be checked before
            // the Wait early-out below: returning Wait here would make the caller block on a
            // message that may never arrive. Consuming the flag means the next poke() falls
            // through and re-polls the future, resuming the computation.
            if self.comms.take_yield_request() {
                return Ok(Action::Yield);
            }
            // If this is the second iteration, we already polled the future and there's no
            // progress that can be made.
            if polled_once_already {
                return Ok(Action::Wait);
            }
            // If we don't have a future, this is an extraneous poke() call, so return Wait.
            let Some(fut) = self.fut.as_mut() else {
                return Ok(Action::Wait);
            };
            // Now poll the future. It may generate some more messages to send or a return value,
            // so go back and check all of those again.
            polled_once_already = true;
            let waker = task::noop_waker();
            let mut cx = Context::from_waker(&waker);
            if let Poll::Ready(result) = fut.poll_unpin(&mut cx) {
                self.result = Some(result);
                self.fut = None;
            }
        }
    }

    fn message(&mut self, from: Participant, data: MessageData) -> Result<(), MessageError> {
        self.comms.push_message(from, data)
    }
}

/// Run a protocol, converting a future into an instance of the Protocol trait.
pub fn make_protocol<T: Send>(
    comms: Comms,
    fut: impl Future<Output = Result<T, ProtocolError>> + Send + 'static,
) -> impl Protocol<Output = T> {
    ProtocolExecutor::new(comms, fut)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::participants::Participant;
    use std::assert_matches;

    #[test]
    #[expect(non_snake_case)]
    fn poke__should_drain_sends_before_yield_and_resume_after() {
        // Given - a protocol future that sends, yields, sends again, then returns
        let comms = Comms::with_buffer_capacity(8);
        let fut = {
            let comms = comms.clone();
            async move {
                let mut chan = comms.shared_channel();
                let wait0 = chan.next_waitpoint();
                chan.send_many(wait0, &1u32)?;
                chan.yield_point().await;
                let wait1 = chan.next_waitpoint();
                chan.send_many(wait1, &2u32)?;
                Ok(42u32)
            }
        };
        let mut protocol = ProtocolExecutor::new(comms, fut);

        // When / Then - the message queued before the yield point surfaces first, the
        // yield is reported, and the next poke resumes the computation to completion
        assert_matches!(protocol.poke(), Ok(Action::SendMany(_)));
        assert_matches!(protocol.poke(), Ok(Action::Yield));
        assert_matches!(protocol.poke(), Ok(Action::SendMany(_)));
        assert_matches!(protocol.poke(), Ok(Action::Return(42)));
    }

    #[test]
    #[allow(clippy::significant_drop_tightening)]
    fn message_buffer_is_bounded() {
        // Given
        let cap = 512;
        let comms = Comms::with_buffer_capacity(cap);
        let attacker = Participant::from(99_u32);

        // When – fill the buffer to capacity
        for i in 0..cap as u64 {
            let header =
                MessageHeader::new(ChannelTag::root_shared()).with_waitpoint(1_000_000 + i);
            let mut message = header.to_bytes().to_vec();
            message.extend_from_slice(&i.to_le_bytes());

            assert!(comms.push_message(attacker, message).is_ok());
        }

        // Then – the next push with a new header must fail
        let header =
            MessageHeader::new(ChannelTag::root_shared()).with_waitpoint(1_000_000 + cap as u64);
        let mut message = header.to_bytes().to_vec();
        message.extend_from_slice(&0u64.to_le_bytes());

        assert_eq!(
            comms.push_message(attacker, message),
            Err(MessageError::BufferFull { capacity: cap }),
        );

        let messages = comms
            .incoming
            .messages
            .lock()
            .expect("lock should not fail");

        assert_eq!(messages.len(), cap);
    }
}
