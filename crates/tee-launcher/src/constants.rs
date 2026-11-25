pub const MPC_CONTAINER_NAME: &str = "mpc-node";
pub const IMAGE_DIGEST_FILE: &str = "/mnt/shared/image-digest.bin";
pub const DSTACK_UNIX_SOCKET: &str = "/var/run/dstack.sock";
pub const DSTACK_USER_CONFIG_FILE: &str = "/tapp/user_config";
/// The guest's `dstack-util`, bind-mounted into the launcher on dstack 0.6+. It comes from the
/// guest rootfs (dm-verity, measured in RTMR2), so the host cannot swap it.
pub const DSTACK_UTIL_PATH: &str = "/usr/local/bin/dstack-util";
pub const MPC_HOME_DIR: &str = "/data";
/// User and group the MPC container runs as in a TEE, outside the ranges a guest OS assigns to
/// its own accounts.
pub const MPC_UID: u32 = 65532;

/// Path on the shared volume where the launcher writes the MPC config and the
/// MPC container reads it.  Both containers mount `shared-volume` at `/mnt/shared`.
pub const MPC_CONFIG_SHARED_PATH: &str = "/mnt/shared/mpc-config.toml";
