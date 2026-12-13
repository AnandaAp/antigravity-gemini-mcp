use antigravity_gemini_mcp::{format_plugin_config, run_server, run_stdio, run_worker, sync_env};

fn print_help() {
    println!(
        "{name} {version}\n\
         Cross-platform OAuth 2.1 + PKCE MCP server and two-way bridge.\n\n\
         USAGE:\n    \
           {name} [OPTIONS]\n\n\
         OPTIONS:\n    \
           --stdio                 Run in stdio MCP bridge mode\n    \
           --worker                Run in cross-platform bridge worker mode (polls BRIDGE_URL)\n    \
           --sync-env              Persist ANTIGRAVITY_LS_ADDRESS, ANTIGRAVITY_CSRF_TOKEN,\n                            \
                                   and optional ANTIGRAVITY_PROJECT_ID from env\n    \
           --print-plugin-config   Print a ready-to-paste mcp_config.json snippet\n    \
           -h, --help              Print help information\n    \
           -V, --version           Print version information\n\n\
         With no flags, starts the HTTP + OAuth 2.1 MCP server.",
        name = env!("CARGO_PKG_NAME"),
        version = env!("CARGO_PKG_VERSION"),
    );
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    for arg in &args {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return;
            }
            "-V" | "--version" => {
                println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
                return;
            }
            "--print-plugin-config" => {
                println!("{}", format_plugin_config());
                return;
            }
            "--sync-env" => match sync_env() {
                Ok(path) => {
                    println!("Synced Antigravity connection info to {}", path.display());
                    return;
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            },
            "--stdio" => {
                if let Err(e) = run_stdio().await {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
                return;
            }
            "--worker" => {
                if let Err(e) = run_worker().await {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
                return;
            }
            other if other.starts_with('-') => {
                eprintln!("Unknown option: {other}\nRun with --help for usage.");
                std::process::exit(2);
            }
            _ => {}
        }
    }

    if let Err(e) = run_server().await {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}
