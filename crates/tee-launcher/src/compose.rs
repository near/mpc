use std::io::Write;
use std::process::Command;
use std::time::Duration;

use launcher_interface::types::DockerSha256Digest;

use crate::constants::{DSTACK_UNIX_SOCKET, MPC_CONFIG_SHARED_PATH, MPC_CONTAINER_NAME, MPC_UID};
use crate::error::LauncherError;
use crate::types::{Platform, PortMapping};

const COMPOSE_TEMPLATE: &str = include_str!("../assets/mpc-node-docker-compose.template.yml");
const COMPOSE_TEE_TEMPLATE: &str =
    include_str!("../assets/mpc-node-docker-compose.tee.template.yml");
const MPC_RESTART_DELAY: Duration = Duration::from_secs(10);

pub fn render_compose_file(
    platform: Platform,
    port_mappings: &[PortMapping],
    image_name: &str,
    manifest_digest: &DockerSha256Digest,
) -> Result<tempfile::NamedTempFile, LauncherError> {
    let template = match platform {
        Platform::Tee => COMPOSE_TEE_TEMPLATE,
        Platform::NonTee => COMPOSE_TEMPLATE,
    };

    let ports: Vec<String> = port_mappings
        .iter()
        .map(PortMapping::docker_compose_value)
        .collect();
    let ports_json = serde_json::to_string(&ports).expect("port list is serializable");

    let rendered = template
        .replace("{{IMAGE_NAME}}", image_name)
        .replace("{{MANIFEST_DIGEST}}", &manifest_digest.to_string())
        .replace("{{CONTAINER_NAME}}", MPC_CONTAINER_NAME)
        .replace("{{UID}}", &MPC_UID.to_string())
        .replace("{{MPC_CONFIG_SHARED_PATH}}", MPC_CONFIG_SHARED_PATH)
        .replace("{{DSTACK_UNIX_SOCKET}}", DSTACK_UNIX_SOCKET)
        .replace("{{PORTS}}", &ports_json);

    tracing::info!(compose = %rendered, "rendered docker-compose file");

    let mut file = tempfile::NamedTempFile::new().map_err(LauncherError::TempFileCreate)?;
    file.write_all(rendered.as_bytes())
        .map_err(|source| LauncherError::FileWrite {
            path: file.path().display().to_string(),
            source,
        })?;

    Ok(file)
}

pub fn launch_mpc_container(
    platform: Platform,
    manifest_digest: &DockerSha256Digest,
    image_name: &str,
    port_mappings: &[PortMapping],
) -> Result<(), LauncherError> {
    tracing::info!(?manifest_digest, "launching MPC node");

    let compose_file = render_compose_file(platform, port_mappings, image_name, manifest_digest)?;
    let compose_path = compose_file.path().display().to_string();

    // The compose file pins a stable top-level project `name`, so the
    // container is reused across restarts rather than recreated, preserving its
    // logs. Compose recreates it only when the rendered config (e.g. image
    // digest) changes.
    docker(&["compose", "-f", &compose_path, "up", "-d"])?;

    tracing::info!("MPC launched successfully.");
    Ok(())
}

/// Restarts the MPC container whenever it fails, until it exits cleanly. It has no Docker restart
/// policy, so nothing but the launcher of the current boot ever starts it.
pub fn keep_mpc_container_running() -> Result<(), LauncherError> {
    restart_on_failure(docker, MPC_RESTART_DELAY)
}

fn restart_on_failure(
    mut docker: impl FnMut(&[&str]) -> Result<String, LauncherError>,
    delay: Duration,
) -> Result<(), LauncherError> {
    loop {
        let exit_code = docker(&["wait", MPC_CONTAINER_NAME])?;
        let exit_code = exit_code.trim();
        if exit_code == "0" {
            return Ok(());
        }
        tracing::warn!(exit_code, "MPC node failed, restarting it");
        std::thread::sleep(delay);
        docker(&["start", MPC_CONTAINER_NAME])?;
    }
}

fn docker(args: &[&str]) -> Result<String, LauncherError> {
    let output = Command::new("docker")
        .args(args)
        .output()
        .map_err(LauncherError::DockerSpawn)?;
    if !output.status.success() {
        return Err(LauncherError::DockerFailed {
            args: args.join(" "),
            output,
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use std::assert_matches;
    use std::num::NonZeroU16;

    use launcher_interface::types::DockerSha256Digest;
    use rstest::rstest;

    use super::*;
    use crate::constants::MPC_HOME_DIR;

    const SAMPLE_IMAGE_NAME: &str = "nearone/mpc-node";

    fn render(
        platform: Platform,
        port_mappings: &[PortMapping],
        digest: &DockerSha256Digest,
    ) -> String {
        let file = render_compose_file(platform, port_mappings, SAMPLE_IMAGE_NAME, digest).unwrap();
        std::fs::read_to_string(file.path()).unwrap()
    }

    fn digest(hex_char: char) -> DockerSha256Digest {
        format!(
            "sha256:{}",
            std::iter::repeat_n(hex_char, 64).collect::<String>()
        )
        .parse()
        .unwrap()
    }

    fn sample_digest() -> DockerSha256Digest {
        digest('a')
    }

    fn empty_port_mappings() -> Vec<PortMapping> {
        vec![]
    }

    fn port_mappings_with_port() -> Vec<PortMapping> {
        vec![PortMapping {
            host: NonZeroU16::new(11780).unwrap(),
            container: NonZeroU16::new(11780).unwrap(),
        }]
    }

    #[test]
    fn render_compose_file__should_confine_the_tee_container() {
        // Given
        let port_mappings = empty_port_mappings();
        let digest = sample_digest();

        // When
        let rendered = render(Platform::Tee, &port_mappings, &digest);

        // Then
        let expected = format!(
            r#"name: mpc-node

services:
  mpc-node:
    image: "{SAMPLE_IMAGE_NAME}@{digest}"
    container_name: "{MPC_CONTAINER_NAME}"
    user: "{MPC_UID}:{MPC_UID}"
    read_only: true
    tmpfs: /tmp
    restart: "no"
    security_opt:
      - no-new-privileges:true
    ports: []
    environment:
      - "DSTACK_ENDPOINT={DSTACK_UNIX_SOCKET}"
    volumes:
      - shared-volume:/mnt/shared
      - mpc-data:{MPC_HOME_DIR}
      - "{DSTACK_UNIX_SOCKET}:{DSTACK_UNIX_SOCKET}"
    command: ["/app/mpc-node", "start-with-config-file", "{MPC_CONFIG_SHARED_PATH}"]

volumes:
  shared-volume:
    name: shared-volume
  mpc-data:
    name: mpc-data
"#
        );
        assert_eq!(rendered, expected);
    }

    #[test]
    fn nontee_mode_excludes_dstack() {
        // given
        let port_mappings = empty_port_mappings();
        let digest = sample_digest();

        // when
        let rendered = render(Platform::NonTee, &port_mappings, &digest);

        // then
        assert!(!rendered.contains("DSTACK_ENDPOINT"));
        assert!(!rendered.contains(DSTACK_UNIX_SOCKET));
    }

    #[test]
    fn includes_security_opts_and_required_volumes() {
        // given
        let port_mappings = empty_port_mappings();
        let digest = sample_digest();

        // when
        let rendered = render(Platform::NonTee, &port_mappings, &digest);

        // then
        assert!(rendered.contains("no-new-privileges:true"));
        assert!(rendered.contains("/tapp:/tapp:ro"));
        assert!(rendered.contains("shared-volume:/mnt/shared"));
        assert!(rendered.contains("mpc-data:/data"));
        assert!(rendered.contains(&format!("container_name: \"{MPC_CONTAINER_NAME}\"")));
    }

    #[rstest]
    #[case::tee(Platform::Tee)]
    #[case::nontee(Platform::NonTee)]
    fn render_compose_file__should_leave_restarting_the_node_to_the_launcher(
        #[case] platform: Platform,
    ) {
        // Given
        let port_mappings = empty_port_mappings();
        let digest = sample_digest();

        // When
        let rendered = render(platform, &port_mappings, &digest);

        // Then
        assert!(rendered.contains(r#"restart: "no""#));
    }

    #[rstest]
    #[case::clean_exit(vec!["0\n"], vec!["wait"])]
    #[case::failure_then_clean_exit(vec!["137\n", "", "0\n"], vec!["wait", "start", "wait"])]
    fn restart_on_failure__should_restart_the_node_until_it_exits_cleanly(
        #[case] docker_outputs: Vec<&str>,
        #[case] expected_commands: Vec<&str>,
    ) {
        // Given
        let mut docker_outputs = docker_outputs.into_iter();
        let mut calls = vec![];

        // When
        let result = restart_on_failure(
            |args| {
                calls.push(args.join(" "));
                Ok(docker_outputs.next().unwrap().to_owned())
            },
            Duration::ZERO,
        );

        // Then
        let expected_calls: Vec<String> = expected_commands
            .iter()
            .map(|command| format!("{command} {MPC_CONTAINER_NAME}"))
            .collect();
        assert_matches!(result, Ok(()));
        assert_eq!(calls, expected_calls);
    }

    #[rstest]
    #[case::wait(1)]
    #[case::start(2)]
    fn restart_on_failure__should_return_the_error_of_a_failed_docker_call(
        #[case] failing_call: usize,
    ) {
        // Given
        let mut calls = 0;

        // When
        let result = restart_on_failure(
            |_| {
                calls += 1;
                if calls >= failing_call {
                    return Err(LauncherError::DockerSpawn(std::io::ErrorKind::Other.into()));
                }
                Ok("137\n".to_owned())
            },
            Duration::ZERO,
        );

        // Then
        assert_matches!(result, Err(LauncherError::DockerSpawn(_)));
        assert_eq!(calls, failing_call);
    }

    #[test]
    fn mounts_config_file_read_only() {
        // given
        let port_mappings = empty_port_mappings();
        let digest = sample_digest();

        // when
        let rendered = render(Platform::NonTee, &port_mappings, &digest);

        // then — config is on the shared volume, referenced in the command
        assert!(rendered.contains(MPC_CONFIG_SHARED_PATH));
    }

    #[test]
    fn includes_start_with_config_file_command() {
        // given
        let port_mappings = empty_port_mappings();
        let digest = sample_digest();

        // when
        let rendered = render(Platform::NonTee, &port_mappings, &digest);

        // then
        assert!(rendered.contains("/app/mpc-node"));
        assert!(rendered.contains(MPC_CONFIG_SHARED_PATH));
    }

    #[test]
    fn image_is_set() {
        // given
        let port_mappings = empty_port_mappings();
        let digest = sample_digest();

        // when
        let rendered = render(Platform::NonTee, &port_mappings, &digest);

        // then
        assert!(rendered.contains(&format!("image: \"{SAMPLE_IMAGE_NAME}@{digest}\"")));
    }

    #[test]
    fn includes_ports() {
        // given
        let port_mappings = port_mappings_with_port();
        let digest = sample_digest();

        // when
        let rendered = render(Platform::NonTee, &port_mappings, &digest);

        // then
        assert!(rendered.contains("11780:11780"));
    }

    #[test]
    fn no_env_section_in_nontee_mode() {
        // given
        let port_mappings = empty_port_mappings();
        let digest = sample_digest();

        // when
        let rendered = render(Platform::NonTee, &port_mappings, &digest);

        // then
        assert!(!rendered.contains("environment:"));
    }
}
