//! TunnixNode: VPN node for Xboard, XiaoBoard and V2Board panels.

mod acme;
mod builder;
mod config;
mod controller;
mod panel;
mod system;

use std::path::PathBuf;

use anyhow::{Context, Result};
use log::{error, info};

#[cfg(all(
    not(target_env = "msvc"),
    not(target_os = "ios"),
    not(target_os = "android")
))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn usage() -> ! {
    eprintln!(
        "TunnixNode {VERSION}

Usage:
  tunnix-node server [-c CONFIG]   Run the node (default {})
  tunnix-node check  [-c CONFIG]   Validate the config file
  tunnix-node x25519               Generate a REALITY key pair
  tunnix-node version              Print version
  tunnix-node add-node --panel xiaoboard|xboard|v2board --api-host URL
              --node-id N --api-key KEY [--node-type T] [-c CONFIG]
                                   Add or update a node in the config file
  tunnix-node remove-node --api-host URL --node-id N [-c CONFIG]",
        config::DEFAULT_CONFIG_PATH
    );
    std::process::exit(2);
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let command = if args.is_empty() {
        "server".to_string()
    } else {
        args.remove(0)
    };
    let mut config_path = PathBuf::from(
        std::env::var("TUNNIX_CONFIG").unwrap_or_else(|_| config::DEFAULT_CONFIG_PATH.into()),
    );
    let mut opts: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    while !args.is_empty() {
        let flag = args.remove(0);
        match flag.as_str() {
            "-c" | "--config" if !args.is_empty() => config_path = PathBuf::from(args.remove(0)),
            f if f.starts_with("--") && !args.is_empty() => {
                opts.insert(f.trim_start_matches("--").to_string(), args.remove(0));
            }
            _ => usage(),
        }
    }

    let code = match command.as_str() {
        "version" | "-v" | "--version" => {
            println!(
                "TunnixNode {VERSION} (core {})",
                shoes::tunnix::core_version()
            );
            0
        }
        "x25519" => match shoes::tunnix::generate_reality_keypair() {
            Ok((private, public)) => {
                println!("Private key: {private}\nPublic key: {public}");
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        "check" => match config::Config::load(&config_path) {
            Ok(c) => {
                println!("OK: {} node(s)", c.nodes.len());
                0
            }
            Err(e) => {
                eprintln!("{e:#}");
                1
            }
        },
        "server" | "run" => match run_server(&config_path) {
            Ok(()) => 0,
            Err(e) => {
                error!("{e:#}");
                eprintln!("{e:#}");
                1
            }
        },
        "add-node" | "remove-node" => {
            match config::edit_nodes(&config_path, command == "add-node", &opts) {
                Ok(msg) => {
                    println!("{msg}");
                    0
                }
                Err(e) => {
                    eprintln!("{e:#}");
                    1
                }
            }
        }
        "help" | "-h" | "--help" => usage(),
        _ => usage(),
    };
    std::process::exit(code);
}

fn run_server(config_path: &std::path::Path) -> Result<()> {
    let config = config::Config::load(config_path)?;
    let _ = shoes::tunnix::init_logging(&config.log.level);
    shoes::tunnix::set_dns_hijack(config.dns_hijack);
    info!(
        "TunnixNode {VERSION} (core {}) starting with {} node(s)",
        shoes::tunnix::core_version(),
        config.nodes.len()
    );
    std::fs::create_dir_all(&config.data_dir)
        .with_context(|| format!("create {}", config.data_dir.display()))?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(8 * 1024 * 1024)
        .enable_all()
        .build()?;
    let result = runtime.block_on(async move {
        // Install a SIGHUP handler before anything can send one (certificate renewal
        // reloads the core with SIGHUP; the default action would kill the process).
        #[cfg(unix)]
        let _hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
        let global_settings = config
            .limits
            .as_ref()
            .and_then(|l| l.to_global_settings_json());
        let core = controller::CoreConfig::with_global_settings(&config.data_dir, global_settings);
        let acme = acme::AcmeManager::new(&config.data_dir, config.acme_email.clone())?;
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let geo = controller::GeoPaths {
            data_dir: Some(config.data_dir.clone()),
            asset_dir: config.asset_dir.clone(),
            geoip_path: config.geoip_path.clone(),
            geosite_path: config.geosite_path.clone(),
        };
        let mut tasks = Vec::new();
        for node in config.nodes.clone() {
            let ctl = controller::NodeController::new(
                node,
                core.clone(),
                &config.data_dir,
                acme.clone(),
                geo.clone(),
            )?;
            tasks.push(tokio::spawn(ctl.run(shutdown_rx.clone())));
        }

        // Start the proxy core once at least one node has a valid config.
        let ready = core.ready.notified();
        tokio::select! {
            _ = ready => {}
            _ = tokio::signal::ctrl_c() => {
                let _ = shutdown_tx.send(true);
                await_controllers(tasks).await;
                return Ok(());
            }
            _ = sigterm() => {
                let _ = shutdown_tx.send(true);
                await_controllers(tasks).await;
                return Ok(());
            }
        }
        info!("core config ready at {}", core.path().display());
        let core_path = core.path().display().to_string();
        let reload_rx = core.subscribe_reload();
        core.mark_started();
        let served = tokio::spawn(async move {
            shoes::tunnix::run_server_with_reload(vec![core_path], reload_rx).await
        })
            .await
            .map_err(anyhow::Error::from)
            .and_then(|res| res.map_err(anyhow::Error::from));

        // Core stopped (signal or fatal error): flush traffic before exiting.
        let _ = shutdown_tx.send(true);
        await_controllers(tasks).await;
        served
    });
    runtime.shutdown_timeout(std::time::Duration::from_secs(3));
    result
}

async fn await_controllers(tasks: Vec<tokio::task::JoinHandle<()>>) {
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), async move {
        for t in tasks {
            let _ = t.await;
        }
    })
    .await;
}

async fn sigterm() {
    #[cfg(unix)]
    {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
            return;
        }
    }
    std::future::pending::<()>().await
}
