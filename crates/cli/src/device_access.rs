use anyhow::{Result, bail};
use clap::Subcommand;

use crate::paths::Paths;
use crate::protocol::Command;
use crate::reply::ReplyExt;
use crate::{client, config, reply, request};

#[derive(Subcommand)]
pub(crate) enum TouchIdCommand {
    /// Enable Touch ID unlock (unlocks the store first if needed).
    On,
    /// Disable Touch ID unlock and remove the enrolled key slot.
    Off,
    /// Show whether Touch ID unlock is available, enabled and ready.
    Status,
}

#[derive(Subcommand)]
pub(crate) enum RemoteUnlockCommand {
    /// Enroll remote unlock for one or more peer devices (default: all active peers).
    Enable {
        /// Peer device names or id prefixes allowed to approve unlocks.
        #[arg(long = "device", value_name = "DEVICE")]
        devices: Vec<String>,
        /// Expire the slot after this duration (e.g. 14d, 30d, never; default 30d).
        #[arg(long)]
        max_age: Option<String>,
    },
    /// Disable remote unlock and remove `device/remote-unlock.slot`.
    Disable,
    /// Show whether remote unlock is enabled and which devices can approve.
    Status,
}

pub(crate) async fn touch_id(
    paths: &Paths,
    command: Option<TouchIdCommand>,
    from_stdin: bool,
) -> Result<()> {
    let status = client::ensure_running(paths).await?;
    match command.unwrap_or(TouchIdCommand::Status) {
        TouchIdCommand::On => {
            if !status.initialized {
                bail!("this device is not set up; run `deadbolt init` or `deadbolt join`");
            }
            let reply = request(paths, Command::TouchIdSet { enabled: true }, from_stdin).await?;
            reply::done(reply)?;
            if cfg!(windows) {
                println!("Windows Hello unlock enabled");
            } else {
                println!("Touch ID unlock enabled");
            }
        }
        TouchIdCommand::Off => {
            request(paths, Command::TouchIdSet { enabled: false }, from_stdin).await?;
            if cfg!(windows) {
                println!("Windows Hello unlock disabled");
            } else {
                println!("Touch ID unlock disabled");
            }
        }
        TouchIdCommand::Status => {
            let state = if !status.touch_id_available {
                "unavailable"
            } else if !status.touch_id_enabled {
                "disabled"
            } else if !status.initialized {
                "enabled (not set up)"
            } else if status.touch_id_ready {
                "enabled (enrolled)"
            } else if status.touch_id_reset {
                "enabled (reset; enter passphrase once)"
            } else {
                "enabled (enter passphrase once to finish turning on)"
            };
            println!("touchid\t{state}");
        }
    }
    Ok(())
}

pub(crate) async fn remote_unlock(
    paths: &Paths,
    command: Option<RemoteUnlockCommand>,
    from_stdin: bool,
) -> Result<()> {
    let status = client::ensure_running(paths).await?;
    match command.unwrap_or(RemoteUnlockCommand::Status) {
        RemoteUnlockCommand::Enable { devices, max_age } => {
            if !status.initialized {
                bail!("this device is not set up; run `deadbolt init` or `deadbolt join`");
            }
            let max_age_secs = match max_age {
                Some(text) => Some(config::parse_timeout(&text)?.map_or(0, |d| d.as_secs().max(1))),
                None => None,
            };
            let info = request(
                paths,
                Command::RemoteUnlockEnable {
                    devices,
                    max_age_secs,
                },
                from_stdin,
            )
            .await?
            .remote_unlock_status()?;
            let names: Vec<&str> = info.approvers.iter().map(|a| a.name.as_str()).collect();
            println!("remote-unlock enabled for: {}", names.join(", "));
        }
        RemoteUnlockCommand::Disable => {
            let reply = client::simple(paths, Command::RemoteUnlockDisable).await?;
            reply::done(reply)?;
            println!("remote-unlock disabled");
        }
        RemoteUnlockCommand::Status => {
            let info = client::simple(paths, Command::RemoteUnlockStatus)
                .await?
                .remote_unlock_status()?;
            if !info.enabled {
                println!("remote-unlock\tdisabled");
            } else if info.expired {
                println!("remote-unlock\texpired (unlock with passphrase and re-enable)");
            } else {
                let names: Vec<String> = info
                    .approvers
                    .iter()
                    .map(|a| {
                        let short: String = a.id.chars().take(8).collect();
                        format!("{} ({short})", a.name)
                    })
                    .collect();
                println!("remote-unlock\tenabled\t{}", names.join(", "));
            }
        }
    }
    Ok(())
}
