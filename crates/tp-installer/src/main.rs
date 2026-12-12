#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(windows)]
mod installer;

#[cfg(windows)]
use installer::{
    default_install_dir, is_elevated, pick_install_folder, run_install, run_uninstall,
    InstallOptions,
};
use serde::Deserialize;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::WindowBuilder;
use wry::WebViewBuilder;

#[cfg(windows)]
#[derive(Debug)]
enum UserEvent {
    EvalJs(String),
    Close,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd")]
enum IpcMessage {
    #[serde(rename = "init")]
    Init,
    #[serde(rename = "browse")]
    Browse,
    #[serde(rename = "install")]
    Install { options: InstallOptions },
    #[serde(rename = "uninstall")]
    Uninstall,
    #[serde(rename = "close")]
    Close,
}

fn parse_cli() -> (bool, bool, Option<String>, bool, bool, bool) {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut silent = false;
    let mut uninstall = false;
    let mut dir = None;
    let mut desktop = true;
    let mut start_menu = true;
    let mut launch = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--silent" | "-s" => silent = true,
            "--uninstall" => uninstall = true,
            "--no-desktop" => desktop = false,
            "--no-startmenu" => start_menu = false,
            "--launch" => launch = true,
            "--dir" if i + 1 < args.len() => {
                dir = Some(args[i + 1].clone());
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    (silent, uninstall, dir, desktop, start_menu, launch)
}

#[cfg(windows)]
fn main() {
    let (silent, uninstall_mode, cli_dir, desktop, start_menu, launch) = parse_cli();

    if silent {
        let res = if uninstall_mode {
            run_uninstall()
        } else {
            let opts = InstallOptions {
                install_dir: cli_dir.unwrap_or_else(default_install_dir),
                create_desktop_shortcut: desktop,
                create_start_menu_shortcut: start_menu,
                launch_after_install: launch,
            };
            run_install(&opts)
        };
        if let Err(e) = res {
            eprintln!("TrafficPolice-Setup error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let title = if uninstall_mode {
        "TrafficPolice Uninstall"
    } else {
        "TrafficPolice Setup"
    };

    let window = WindowBuilder::new()
        .with_title(title)
        .with_inner_size(LogicalSize::new(540.0, 440.0))
        .with_resizable(false)
        .build(&event_loop)
        .expect("Failed to create installer window");

    let initial_dir = cli_dir.unwrap_or_else(default_install_dir);
    let elevated = is_elevated();

    let html = INSTALLER_HTML
        .replace("__UNINSTALL_MODE__", if uninstall_mode { "true" } else { "false" })
        .replace("__ELEVATED__", if elevated { "true" } else { "false" })
        .replace(
            "__DEFAULT_DIR__",
            &serde_json::to_string(&initial_dir).unwrap_or_else(|_| "\"C:\\\\Program Files\\\\TrafficPolice\"".into()),
        );

    let webview = WebViewBuilder::new()
        .with_html(html)
        .with_ipc_handler(move |req| {
            let body = req.body();
            let Ok(msg) = serde_json::from_str::<IpcMessage>(body) else {
                return;
            };
            match msg {
                IpcMessage::Init => {}
                IpcMessage::Browse => {
                    if let Some(folder) = pick_install_folder() {
                        let js = format!(
                            "window.__onBrowseResult({});",
                            serde_json::to_string(&folder).unwrap_or_default()
                        );
                        let _ = proxy.send_event(UserEvent::EvalJs(js));
                    }
                }
                IpcMessage::Install { options } => {
                    let res = run_install(&options);
                    let js = match res {
                        Ok(msg) => format!(
                            "window.__onActionDone(true, {});",
                            serde_json::to_string(&msg).unwrap_or_default()
                        ),
                        Err(err) => format!(
                            "window.__onActionDone(false, {});",
                            serde_json::to_string(&err).unwrap_or_default()
                        ),
                    };
                    let _ = proxy.send_event(UserEvent::EvalJs(js));
                }
                IpcMessage::Uninstall => {
                    let res = run_uninstall();
                    let js = match res {
                        Ok(msg) => format!(
                            "window.__onActionDone(true, {});",
                            serde_json::to_string(&msg).unwrap_or_default()
                        ),
                        Err(err) => format!(
                            "window.__onActionDone(false, {});",
                            serde_json::to_string(&err).unwrap_or_default()
                        ),
                    };
                    let _ = proxy.send_event(UserEvent::EvalJs(js));
                }
                IpcMessage::Close => {
                    let _ = proxy.send_event(UserEvent::Close);
                }
            }
        })
        .build(&window)
        .expect("Failed to create WebView2");

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => *control_flow = ControlFlow::Exit,
            Event::UserEvent(UserEvent::EvalJs(js)) => {
                let _ = webview.evaluate_script(&js);
            }
            Event::UserEvent(UserEvent::Close) => {
                *control_flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
}

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
const INSTALLER_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<style>
  :root {
    --bg: #f3f5f9;
    --card: #ffffff;
    --text: #141820;
    --muted: #5a6475;
    --border: #dfe4ec;
    --accent: #0067c0;
    --accent-hover: #00559f;
    --success: #0f7b0f;
    --danger: #c42b1c;
  }
  * { box-sizing: border-box; font-family: "Segoe UI Variable", "Segoe UI", sans-serif; }
  body {
    margin: 0; padding: 24px; background: var(--bg); color: var(--text);
    display: flex; flex-direction: column; height: 100vh; user-select: none;
  }
  .header { display: flex; align-items: center; gap: 12px; margin-bottom: 18px; }
  .logo {
    width: 40px; height: 40px; border-radius: 10px;
    background: linear-gradient(135deg, #0067c0, #0091ea);
    color: #fff; font-weight: 700; font-size: 16px;
    display: grid; place-items: center;
    box-shadow: 0 4px 12px rgba(0,103,192,0.22);
  }
  .title h1 { margin: 0; font-size: 18px; font-weight: 600; }
  .title p { margin: 2px 0 0; font-size: 12.5px; color: var(--muted); }
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: 12px;
    padding: 18px; flex: 1; display: flex; flex-direction: column; gap: 14px;
    box-shadow: 0 2px 10px rgba(0,0,0,0.04);
  }
  label.field-label { font-size: 12.5px; font-weight: 600; color: var(--text); display: block; margin-bottom: 6px; }
  .path-row { display: flex; gap: 8px; }
  input[type="text"] {
    flex: 1; padding: 8px 11px; border: 1px solid var(--border); border-radius: 7px;
    font-size: 13px; color: var(--text); background: #fafbfd; outline: none;
  }
  input[type="text"]:focus { border-color: var(--accent); background: #fff; }
  button {
    padding: 8px 16px; border-radius: 7px; border: 1px solid var(--border);
    background: #fff; color: var(--text); font-size: 13px; font-weight: 600; cursor: pointer;
  }
  button:hover { background: #f0f3f7; }
  button.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
  button.primary:hover { background: var(--accent-hover); }
  button.danger { background: var(--danger); border-color: var(--danger); color: #fff; }
  button:disabled { opacity: 0.6; cursor: not-allowed; }
  .checks { display: flex; flex-direction: column; gap: 10px; margin-top: 4px; }
  .check { display: flex; align-items: center; gap: 9px; font-size: 13px; cursor: pointer; }
  .check input { width: 16px; height: 16px; accent-color: var(--accent); }
  .note { font-size: 12px; color: var(--muted); line-height: 1.45; }
  .status {
    padding: 10px 12px; border-radius: 8px; font-size: 12.5px; display: none;
  }
  .status.ok { display: block; background: #e8f5e9; color: var(--success); border: 1px solid #c8e6c9; }
  .status.err { display: block; background: #fdecea; color: var(--danger); border: 1px solid #f5c6cb; }
  .footer { display: flex; justify-content: flex-end; gap: 10px; margin-top: 16px; }
</style>
</head>
<body>
  <div class="header">
    <div class="logo">TP</div>
    <div class="title">
      <h1 id="hdrTitle">TrafficPolice v1.0.4 Setup</h1>
      <p id="hdrSub">Desktop Firewall &amp; Network Visibility &bull; Developed by Sarthak</p>
    </div>
  </div>

  <div class="card" id="installView">
    <div>
      <label class="field-label" for="dirInput">Install Location</label>
      <div class="path-row">
        <input id="dirInput" type="text" />
        <button id="browseBtn" type="button">Browse...</button>
      </div>
    </div>
    <div class="checks">
      <label class="check"><input id="chkDesktop" type="checkbox" checked /> Create Desktop shortcut (TrafficPolice.lnk)</label>
      <label class="check"><input id="chkStartMenu" type="checkbox" checked /> Create Start Menu shortcut</label>
      <label class="check"><input id="chkLaunch" type="checkbox" checked /> Launch TrafficPolice after install</label>
    </div>
    <div class="note" id="elevNote"></div>
    <div class="status" id="statusBox"></div>
  </div>

  <div class="card" id="uninstallView" style="display:none;">
    <div style="font-size:14px;font-weight:600;">Remove TrafficPolice from this PC?</div>
    <div class="note">
      This will remove TrafficPolice, its Desktop and Start Menu shortcuts, and its Control Panel entry.
    </div>
    <div class="status" id="uninstStatus"></div>
  </div>

  <div class="footer">
    <button id="cancelBtn" type="button">Cancel</button>
    <button id="actionBtn" type="button" class="primary">Install</button>
  </div>

<script>
  const UNINSTALL = __UNINSTALL_MODE__;
  const ELEVATED = __ELEVATED__;
  const DEFAULT_DIR = __DEFAULT_DIR__;

  const dirInput = document.getElementById('dirInput');
  const browseBtn = document.getElementById('browseBtn');
  const chkDesktop = document.getElementById('chkDesktop');
  const chkStartMenu = document.getElementById('chkStartMenu');
  const chkLaunch = document.getElementById('chkLaunch');
  const actionBtn = document.getElementById('actionBtn');
  const cancelBtn = document.getElementById('cancelBtn');
  const statusBox = document.getElementById('statusBox');
  const uninstStatus = document.getElementById('uninstStatus');

  let done = false;
  dirInput.value = DEFAULT_DIR;

  if (UNINSTALL) {
    document.getElementById('hdrTitle').textContent = 'Uninstall TrafficPolice';
    document.getElementById('hdrSub').textContent = 'Remove application and shortcuts';
    document.getElementById('installView').style.display = 'none';
    document.getElementById('uninstallView').style.display = 'flex';
    actionBtn.textContent = 'Uninstall';
    actionBtn.className = 'danger';
  } else {
    document.getElementById('elevNote').textContent = ELEVATED
      ? 'Running with Administrator privileges (will register for all users).'
      : 'Installing for current user. You can choose any writable folder (e.g. C:\\TrafficPolice).';
  }

  function send(obj) {
    window.ipc.postMessage(JSON.stringify(obj));
  }

  window.__onBrowseResult = (path) => {
    if (path) dirInput.value = path;
  };

  window.__onActionDone = (ok, msg) => {
    actionBtn.disabled = false;
    const box = UNINSTALL ? uninstStatus : statusBox;
    box.className = 'status ' + (ok ? 'ok' : 'err');
    box.textContent = msg;
    if (ok) {
      done = true;
      actionBtn.textContent = 'Finish';
      actionBtn.className = 'primary';
      cancelBtn.style.display = 'none';
    }
  };

  browseBtn.addEventListener('click', () => send({ cmd: 'browse' }));
  cancelBtn.addEventListener('click', () => send({ cmd: 'close' }));
  actionBtn.addEventListener('click', () => {
    if (done) {
      send({ cmd: 'close' });
      return;
    }
    actionBtn.disabled = true;
    if (UNINSTALL) {
      send({ cmd: 'uninstall' });
    } else {
      send({
        cmd: 'install',
        options: {
          install_dir: dirInput.value,
          create_desktop_shortcut: chkDesktop.checked,
          create_start_menu_shortcut: chkStartMenu.checked,
          launch_after_install: chkLaunch.checked
        }
      });
    }
  });
</script>
</body>
</html>
"#;
