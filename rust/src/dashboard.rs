//! Local dashboard: the analysis history and the **settings page**.
//!
//! Two pages, one process:
//!   `/`          activity — the full evidence trail for every observation
//!   `/settings`  toggles — channels, alerts, privacy, enforcement
//!
//! The settings page writes `config.toml`; a running agent watches that file
//! and hot-applies the settings it can change safely (`Agent::apply_config`).
//!
//! Hand-rolled HTTP over `TcpListener` — no web framework for a local page.
//!
//! SRS refs: FR-CF-01..FR-CF-11, FR-UI-05, NFR-U-05, C-06.

use crate::store::Store;
use argon2::{password_hash::PasswordHash, Argon2, PasswordVerifier};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Where the settings page writes. Set once by the caller.
static CONFIG_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);
static ADMIN_PASSWORD_HASH: Mutex<Option<String>> = Mutex::new(None);
static ADMIN_SESSIONS: Mutex<Option<HashMap<String, Instant>>> = Mutex::new(None);
const ADMIN_SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);

const COLORS: &str = r##"{
  "benign":["#0f5132","#d1e7dd"],"unknown":["#41464b","#e2e3e5"],
  "suspicious":["#664d03","#fff3cd"],"phishing":["#842029","#f8d7da"],
  "malware_distribution":["#842029","#f8d7da"],"scam":["#664d03","#fff3cd"],
  "adult":["#3b2f63","#e2ddf5"],"blocked_by_policy":["#842029","#f8d7da"]
}"##;

const STYLE: &str = r##"
  @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500;600;700&family=Orbitron:wght@500;700;800;900&family=Rajdhani:wght@500;600;700&display=swap');

  :root {
    --bg-void: #05070c;
    --bg-surface: rgba(13, 19, 33, 0.75);
    --bg-surface-elevated: rgba(18, 27, 46, 0.85);
    --border-subtle: rgba(255, 255, 255, 0.08);
    --border-cyan: rgba(0, 240, 255, 0.25);
    --border-active: rgba(0, 240, 255, 0.65);
    --cyan-neon: #00f0ff;
    --cyan-glow: rgba(0, 240, 255, 0.35);
    --cyan-dim: rgba(0, 240, 255, 0.12);
    --emerald-neon: #00ff88;
    --emerald-dim: rgba(0, 255, 136, 0.12);
    --crimson-neon: #ff3366;
    --crimson-dim: rgba(255, 51, 102, 0.15);
    --amber-neon: #f59e0b;
    --amber-dim: rgba(245, 158, 11, 0.12);
    --purple-neon: #a855f7;
    --text-primary: #f8fafc;
    --text-secondary: #94a3b8;
    --text-muted: #64748b;
    --font-heading: 'Rajdhani', -apple-system, sans-serif;
    --font-display: 'Orbitron', 'Rajdhani', sans-serif;
    --font-body: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    --font-mono: 'JetBrains Mono', SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }

  * { box-sizing: border-box; }
  ::selection { background: rgba(0, 240, 255, 0.3); color: #fff; }

  body {
    font-family: var(--font-body);
    font-size: 14px;
    line-height: 1.6;
    margin: 0;
    padding: 0 0 120px;
    background-color: var(--bg-void);
    background-image: 
      radial-gradient(circle at 12% 10%, rgba(0, 240, 255, 0.08) 0%, transparent 45%),
      radial-gradient(circle at 88% 25%, rgba(168, 85, 247, 0.07) 0%, transparent 45%),
      radial-gradient(circle at 50% 90%, rgba(0, 255, 136, 0.05) 0%, transparent 50%),
      linear-gradient(rgba(255, 255, 255, 0.015) 1px, transparent 1px),
      linear-gradient(90deg, rgba(255, 255, 255, 0.015) 1px, transparent 1px);
    background-size: 100% 100%, 100% 100%, 100% 100%, 40px 40px, 40px 40px;
    color: var(--text-primary);
    min-height: 100vh;
    -webkit-font-smoothing: antialiased;
  }

  /* HUD Top Navbar */
  .hud-nav {
    position: sticky;
    top: 0;
    z-index: 100;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 14px 32px;
    background: rgba(8, 12, 22, 0.85);
    backdrop-filter: blur(20px);
    border-bottom: 1px solid rgba(0, 240, 255, 0.18);
    box-shadow: 0 4px 30px rgba(0, 0, 0, 0.6), 0 1px 0 rgba(0, 240, 255, 0.1);
  }

  .nav-brand {
    display: flex;
    align-items: center;
    gap: 14px;
    text-decoration: none;
    color: inherit;
  }

  .logo-icon {
    width: 36px;
    height: 36px;
    border-radius: 9px;
    background: linear-gradient(135deg, rgba(0, 240, 255, 0.2), rgba(168, 85, 247, 0.1));
    border: 1px solid var(--border-cyan);
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--cyan-neon);
    box-shadow: 0 0 16px rgba(0, 240, 255, 0.25);
    animation: pulse-logo 4s ease-in-out infinite;
  }

  @keyframes pulse-logo {
    0%, 100% { box-shadow: 0 0 14px rgba(0, 240, 255, 0.2); }
    50% { box-shadow: 0 0 24px rgba(0, 240, 255, 0.45); }
  }

  .brand-text { display: flex; flex-direction: column; }
  .brand-title {
    font-family: var(--font-display);
    font-size: 17px;
    font-weight: 800;
    letter-spacing: 0.12em;
    background: linear-gradient(135deg, #ffffff 40%, var(--cyan-neon) 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
  }
  .brand-badge {
    font-family: var(--font-mono);
    font-size: 10px;
    letter-spacing: 0.08em;
    color: var(--cyan-neon);
    opacity: 0.85;
  }

  .hud-tabs {
    display: flex;
    align-items: center;
    gap: 6px;
    background: rgba(14, 20, 36, 0.8);
    padding: 4px;
    border-radius: 10px;
    border: 1px solid var(--border-subtle);
  }

  .hud-tab {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 7px 18px;
    border-radius: 7px;
    font-family: var(--font-heading);
    font-size: 14px;
    font-weight: 600;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    text-decoration: none;
    color: var(--text-secondary);
    transition: all 0.2s ease;
  }
  .hud-tab:hover { color: #fff; background: rgba(255, 255, 255, 0.05); }
  .hud-tab.active {
    background: linear-gradient(135deg, rgba(0, 240, 255, 0.2), rgba(0, 114, 255, 0.2));
    color: var(--cyan-neon);
    border: 1px solid var(--border-cyan);
    box-shadow: 0 0 16px rgba(0, 240, 255, 0.2);
  }
  .hud-tab-idx {
    font-family: var(--font-mono);
    font-size: 11px;
    opacity: 0.6;
  }

  .nav-status {
    display: flex;
    align-items: center;
    gap: 10px;
    background: rgba(14, 20, 36, 0.6);
    padding: 6px 14px;
    border-radius: 999px;
    border: 1px solid var(--border-subtle);
  }
  .radar-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--emerald-neon);
    box-shadow: 0 0 10px var(--emerald-neon);
    animation: blink-dot 2s infinite;
  }
  @keyframes blink-dot {
    0%, 100% { opacity: 1; transform: scale(1); }
    50% { opacity: 0.4; transform: scale(0.85); }
  }
  .status-lbl {
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.05em;
    color: var(--emerald-neon);
  }

  /* Main Container */
  .layout-wrap {
    max-width: 1080px;
    margin: 0 auto;
    padding: 32px 24px 0;
  }

  .page-header {
    margin-bottom: 24px;
  }
  .page-tag {
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 600;
    color: var(--cyan-neon);
    letter-spacing: 0.15em;
    text-transform: uppercase;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 6px;
    opacity: 0.9;
  }
  .page-tag::before {
    content: "";
    display: inline-block;
    width: 6px;
    height: 6px;
    background: var(--cyan-neon);
    border-radius: 50%;
    box-shadow: 0 0 8px var(--cyan-neon);
  }

  h1 {
    font-family: var(--font-display);
    font-size: 26px;
    font-weight: 800;
    letter-spacing: 0.03em;
    margin: 0 0 8px;
    color: #fff;
    text-shadow: 0 0 20px rgba(0, 240, 255, 0.2);
  }

  .sub {
    color: var(--text-secondary);
    margin-bottom: 22px;
    font-size: 13px;
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .sub code {
    background: rgba(0, 240, 255, 0.1);
    color: var(--cyan-neon);
    border: 1px solid rgba(0, 240, 255, 0.2);
    padding: 2px 7px;
    border-radius: 5px;
    font-family: var(--font-mono);
    font-size: 12px;
  }

  /* Warning / MV3 Advisory Box */
  .warn {
    background: rgba(245, 158, 11, 0.07);
    border: 1px solid rgba(245, 158, 11, 0.35);
    border-left: 4px solid var(--amber-neon);
    color: #fde68a;
    padding: 16px 20px;
    border-radius: 12px;
    margin-bottom: 24px;
    font-size: 13.5px;
    line-height: 1.6;
    display: flex;
    gap: 16px;
    align-items: flex-start;
    box-shadow: 0 8px 30px rgba(0, 0, 0, 0.4), 0 0 16px rgba(245, 158, 11, 0.1);
    backdrop-filter: blur(12px);
  }
  .warn-icon {
    font-size: 20px;
    line-height: 1;
    flex-shrink: 0;
    margin-top: 2px;
    filter: drop-shadow(0 0 8px rgba(245, 158, 11, 0.6));
  }
  .warn b { color: #fff; font-weight: 700; }
  .warn code {
    background: rgba(245, 158, 11, 0.18);
    color: #fef08a;
    border: 1px solid rgba(245, 158, 11, 0.3);
    padding: 1px 6px;
    border-radius: 4px;
    font-family: var(--font-mono);
    font-size: 12px;
  }

  /* Preset Controller Bar */
  .preset-bar {
    display: flex;
    align-items: center;
    gap: 12px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: 12px;
    padding: 12px 18px;
    margin-bottom: 24px;
    backdrop-filter: blur(16px);
    flex-wrap: wrap;
  }
  .preset-label {
    font-family: var(--font-heading);
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.1em;
    color: var(--cyan-neon);
    text-transform: uppercase;
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .preset-btns {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
  }
  .btn-preset {
    font-family: var(--font-mono);
    font-size: 11.5px;
    font-weight: 600;
    padding: 6px 14px;
    border-radius: 6px;
    background: rgba(255, 255, 255, 0.04);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    cursor: pointer;
    transition: all 0.2s ease;
  }
  .btn-preset:hover {
    background: rgba(0, 240, 255, 0.1);
    color: #fff;
    border-color: var(--border-cyan);
    box-shadow: 0 0 12px rgba(0, 240, 255, 0.2);
  }

  /* Form Panels & Fieldsets */
  .panel {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: 16px;
    padding: 24px 28px;
    margin-bottom: 24px;
    backdrop-filter: blur(20px);
    box-shadow: 0 12px 40px rgba(0, 0, 0, 0.45);
    transition: border-color 0.3s ease, box-shadow 0.3s ease;
  }
  .panel:hover {
    border-color: rgba(0, 240, 255, 0.2);
    box-shadow: 0 16px 48px rgba(0, 0, 0, 0.55), 0 0 20px rgba(0, 240, 255, 0.05);
  }

  fieldset {
    border: 1px solid rgba(255, 255, 255, 0.06);
    background: rgba(16, 24, 42, 0.4);
    border-radius: 14px;
    padding: 20px 22px;
    margin: 0 0 24px;
    transition: border-color 0.25s ease;
  }
  fieldset:hover {
    border-color: rgba(0, 240, 255, 0.2);
  }

  legend {
    font-family: var(--font-heading);
    font-weight: 700;
    font-size: 14px;
    padding: 4px 12px;
    text-transform: uppercase;
    letter-spacing: 0.12em;
    color: var(--cyan-neon);
    background: rgba(8, 14, 26, 0.9);
    border: 1px solid var(--border-cyan);
    border-radius: 6px;
    box-shadow: 0 0 12px rgba(0, 240, 255, 0.15);
  }

  /* Option Rows */
  .opt {
    display: flex;
    gap: 16px;
    align-items: center;
    padding: 14px 12px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.04);
    border-radius: 8px;
    transition: background 0.2s ease;
  }
  .opt:hover {
    background: rgba(255, 255, 255, 0.02);
  }
  .opt:last-child { border-bottom: 0; }

  .opt label {
    flex: 1;
    cursor: pointer;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .opt-title {
    font-size: 14.5px;
    font-weight: 600;
    color: #fff;
    letter-spacing: 0.01em;
  }
  .hint {
    color: var(--text-secondary);
    font-size: 12.5px;
    line-height: 1.5;
  }
  .opt label .hint { display: block; margin-top: 2px; }

  /* Cyber Toggle Switches */
  input[type="checkbox"] {
    appearance: none;
    -webkit-appearance: none;
    width: 46px;
    height: 24px;
    border-radius: 999px;
    background: rgba(255, 255, 255, 0.1);
    border: 1px solid rgba(255, 255, 255, 0.2);
    position: relative;
    cursor: pointer;
    outline: none;
    flex-shrink: 0;
    transition: all 0.25s cubic-bezier(0.4, 0, 0.2, 1);
  }
  input[type="checkbox"]::after {
    content: '';
    position: absolute;
    top: 2px;
    left: 2px;
    width: 18px;
    height: 18px;
    border-radius: 50%;
    background: #94a3b8;
    transition: all 0.25s cubic-bezier(0.4, 0, 0.2, 1);
    box-shadow: 0 2px 5px rgba(0, 0, 0, 0.5);
  }
  input[type="checkbox"]:hover {
    border-color: rgba(0, 240, 255, 0.5);
  }
  input[type="checkbox"]:checked {
    background: rgba(0, 240, 255, 0.22);
    border-color: var(--cyan-neon);
    box-shadow: 0 0 14px rgba(0, 240, 255, 0.35);
  }
  input[type="checkbox"]:checked::after {
    transform: translateX(22px);
    background: var(--cyan-neon);
    box-shadow: 0 0 10px var(--cyan-neon);
  }

  /* Master Enable Featured Option */
  .master-opt {
    background: linear-gradient(135deg, rgba(0, 240, 255, 0.08), rgba(0, 114, 255, 0.05));
    border: 1px solid var(--border-cyan);
    padding: 16px 18px;
    border-radius: 12px;
    margin-bottom: 16px;
    box-shadow: 0 0 20px rgba(0, 240, 255, 0.1);
  }
  .master-opt .opt-title {
    font-size: 16px;
    color: var(--cyan-neon);
    text-shadow: 0 0 12px rgba(0, 240, 255, 0.4);
  }
  .status-badge {
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 700;
    padding: 3px 10px;
    border-radius: 6px;
    letter-spacing: 0.06em;
    background: rgba(245, 158, 11, 0.15);
    border: 1px solid rgba(245, 158, 11, 0.4);
    color: var(--amber-neon);
    align-self: flex-start;
  }
  .status-badge.armed {
    background: rgba(0, 255, 136, 0.15);
    border-color: rgba(0, 255, 136, 0.4);
    color: var(--emerald-neon);
    box-shadow: 0 0 12px rgba(0, 255, 136, 0.25);
  }

  /* Select & Input Elements */
  select, input[type="number"] {
    font-family: var(--font-mono);
    font-size: 13px;
    padding: 8px 14px;
    border: 1px solid var(--border-subtle);
    border-radius: 8px;
    background: rgba(8, 12, 22, 0.85);
    color: #fff;
    outline: none;
    transition: all 0.2s ease;
  }
  select:focus, input[type="number"]:focus, textarea:focus {
    border-color: var(--cyan-neon);
    box-shadow: 0 0 16px rgba(0, 240, 255, 0.35);
  }
  select {
    cursor: pointer;
    min-width: 180px;
  }

  /* Full Width Terminal Elements */
  .full {
    display: block !important;
    padding: 16px 0 8px;
  }
  .full > label {
    display: block;
    margin-bottom: 8px;
    font-weight: 600;
    font-size: 14px;
    color: #fff;
  }

  /* Threat Categories Grid */
  .cats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
    gap: 12px;
    margin-top: 10px;
  }
  .cat-card {
    background: rgba(14, 22, 38, 0.6);
    border: 1px solid var(--border-subtle);
    border-radius: 10px;
    padding: 12px 14px;
    cursor: pointer;
    display: flex;
    flex-direction: column;
    gap: 6px;
    transition: all 0.2s ease;
    user-select: none;
  }
  .cat-card:hover {
    background: rgba(20, 32, 54, 0.8);
    border-color: rgba(255, 255, 255, 0.2);
  }
  .cat-card.active {
    background: rgba(var(--cat-rgb, 0, 240, 255), 0.12);
    border-color: var(--cat-color, var(--cyan-neon));
    box-shadow: 0 0 16px rgba(var(--cat-rgb, 0, 240, 255), 0.25);
  }
  .cat-card-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .cat-card-title {
    display: flex;
    align-items: center;
    gap: 8px;
    font-weight: 600;
    font-size: 13.5px;
    color: #fff;
  }
  .cat-card-desc {
    font-size: 12px;
    color: var(--text-secondary);
    line-height: 1.4;
  }
  .cat-card-tag {
    font-family: var(--font-mono);
    font-size: 10.5px;
    color: var(--cat-color, var(--cyan-neon));
    opacity: 0.85;
  }

  /* Terminal Boxes */
  .terminal-box {
    background: rgba(6, 9, 16, 0.95);
    border: 1px solid rgba(0, 240, 255, 0.2);
    border-radius: 10px;
    overflow: hidden;
    margin-top: 8px;
    box-shadow: 0 8px 30px rgba(0, 0, 0, 0.6);
  }
  .terminal-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 8px 14px;
    background: rgba(14, 20, 34, 0.9);
    border-bottom: 1px solid rgba(255, 255, 255, 0.06);
  }
  .terminal-title {
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--cyan-neon);
    letter-spacing: 0.08em;
  }
  textarea {
    width: 100%;
    min-height: 90px;
    padding: 12px 14px;
    background: transparent;
    color: #e2e8f0;
    font-family: var(--font-mono);
    font-size: 12.5px;
    line-height: 1.6;
    border: 0;
    outline: none;
    resize: vertical;
  }
  .terminal-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 6px 14px;
    background: rgba(10, 15, 26, 0.8);
    border-top: 1px solid rgba(255, 255, 255, 0.04);
  }

  /* Blocked Domain Chips */
  .blocked-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 8px;
    min-height: 28px;
  }
  .domain-chip {
    font-family: var(--font-mono);
    font-size: 11.5px;
    padding: 3px 10px;
    border-radius: 6px;
    background: rgba(255, 51, 102, 0.12);
    border: 1px solid rgba(255, 51, 102, 0.35);
    color: #ff99b3;
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .domain-chip::before {
    content: "•";
    color: var(--crimson-neon);
  }
  .empty-chip {
    color: var(--text-muted);
    font-style: italic;
    font-size: 12.5px;
  }

  /* Days Stepper Group */
  .stepper-wrap {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
  }
  .btn-mini-day {
    font-family: var(--font-mono);
    font-size: 11px;
    padding: 4px 10px;
    border-radius: 6px;
    background: rgba(255, 255, 255, 0.05);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    cursor: pointer;
    transition: all 0.2s ease;
  }
  .btn-mini-day:hover {
    background: rgba(0, 240, 255, 0.15);
    border-color: var(--border-cyan);
    color: #fff;
  }

  /* Sticky Action Dock */
  .dock-bar {
    position: fixed;
    bottom: 0;
    left: 0;
    right: 0;
    z-index: 90;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 16px 36px;
    background: rgba(8, 12, 22, 0.9);
    backdrop-filter: blur(24px);
    border-top: 1px solid rgba(0, 240, 255, 0.2);
    box-shadow: 0 -8px 40px rgba(0, 0, 0, 0.7), 0 -1px 0 rgba(0, 240, 255, 0.1);
  }

  .dock-left {
    display: flex;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
  }

  .ep-pill {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    background: rgba(14, 20, 36, 0.85);
    border: 1px solid var(--border-subtle);
    padding: 6px 14px;
    border-radius: 8px;
    font-family: var(--font-mono);
    font-size: 12px;
    color: var(--text-secondary);
  }
  .ep-pill code {
    color: var(--cyan-neon);
    background: transparent;
    padding: 0;
  }

  .dirty-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-family: var(--font-mono);
    font-size: 11px;
    padding: 4px 10px;
    border-radius: 6px;
    letter-spacing: 0.06em;
    background: rgba(0, 255, 136, 0.1);
    border: 1px solid rgba(0, 255, 136, 0.3);
    color: var(--emerald-neon);
    transition: all 0.3s ease;
  }
  .dirty-badge.is-dirty {
    background: rgba(245, 158, 11, 0.15);
    border-color: rgba(245, 158, 11, 0.45);
    color: var(--amber-neon);
    box-shadow: 0 0 12px rgba(245, 158, 11, 0.25);
  }

  .dock-right {
    display: flex;
    align-items: center;
    gap: 12px;
  }

  /* Buttons */
  button {
    font-family: var(--font-heading);
    font-size: 14.5px;
    font-weight: 700;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    padding: 10px 24px;
    border-radius: 8px;
    border: 1px solid transparent;
    cursor: pointer;
    transition: all 0.25s cubic-bezier(0.4, 0, 0.2, 1);
  }

  .btn-cyber {
    background: linear-gradient(135deg, #00f0ff 0%, #0072ff 100%);
    color: #030712;
    border: 1px solid #00f0ff;
    box-shadow: 0 0 24px rgba(0, 240, 255, 0.45);
    position: relative;
    overflow: hidden;
  }
  .btn-cyber:hover {
    transform: translateY(-1px);
    box-shadow: 0 0 32px rgba(0, 240, 255, 0.7);
    filter: brightness(1.1);
  }
  .btn-cyber:active {
    transform: translateY(1px);
  }

  .btn-glass {
    background: rgba(255, 255, 255, 0.05);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
  }
  .btn-glass:hover {
    background: rgba(255, 255, 255, 0.1);
    color: #fff;
    border-color: rgba(255, 255, 255, 0.2);
  }

  /* Toast notification */
  #toast {
    position: fixed;
    top: 24px;
    right: 28px;
    z-index: 1000;
    padding: 14px 22px;
    border-radius: 10px;
    background: rgba(14, 24, 40, 0.95);
    backdrop-filter: blur(20px);
    border: 1px solid var(--emerald-neon);
    color: #fff;
    font-family: var(--font-heading);
    font-size: 15px;
    font-weight: 700;
    letter-spacing: 0.04em;
    box-shadow: 0 12px 40px rgba(0, 0, 0, 0.8), 0 0 24px rgba(0, 255, 136, 0.3);
    display: none;
    max-width: 420px;
    animation: toast-slide 0.3s cubic-bezier(0.16, 1, 0.3, 1);
  }
  #toast.err {
    border-color: var(--crimson-neon);
    box-shadow: 0 12px 40px rgba(0, 0, 0, 0.8), 0 0 24px rgba(255, 51, 102, 0.35);
  }
  @keyframes toast-slide {
    from { opacity: 0; transform: translateY(-12px); }
    to { opacity: 1; transform: translateY(0); }
  }

  /* Activity Page Styles */
  .stats {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px;
    margin-bottom: 24px;
  }
  .stat {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: 12px;
    padding: 16px 18px;
    backdrop-filter: blur(16px);
    transition: all 0.2s ease;
  }
  .stat:hover {
    border-color: var(--border-cyan);
    box-shadow: 0 0 16px rgba(0, 240, 255, 0.1);
  }
  .stat b {
    display: block;
    font-family: var(--font-mono);
    font-size: 24px;
    font-weight: 700;
    color: #fff;
    letter-spacing: -0.02em;
  }
  .stat span {
    color: var(--text-secondary);
    font-family: var(--font-mono);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
  }

  .card {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-left-width: 4px;
    border-radius: 12px;
    padding: 16px 20px;
    margin-bottom: 12px;
    backdrop-filter: blur(16px);
    transition: all 0.25s ease;
  }
  .card:hover {
    transform: translateX(2px);
    background: rgba(18, 27, 46, 0.85);
  }

  .row {
    display: flex;
    justify-content: space-between;
    gap: 14px;
    align-items: baseline;
    flex-wrap: wrap;
  }
  .host {
    font-family: var(--font-mono);
    font-size: 14px;
    font-weight: 600;
    color: #fff;
    word-break: break-all;
  }
  .pill {
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 700;
    padding: 3px 10px;
    border-radius: 999px;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    white-space: nowrap;
  }
  .exp {
    margin-top: 8px;
    color: #cbd5e1;
    font-size: 13.5px;
    line-height: 1.5;
  }
  .meta {
    margin-top: 12px;
    font-size: 12px;
    color: var(--text-muted);
    display: flex;
    gap: 16px;
    flex-wrap: wrap;
    font-family: var(--font-mono);
  }
  .meta span {
    background: rgba(255, 255, 255, 0.03);
    padding: 2px 8px;
    border-radius: 4px;
    border: 1px solid rgba(255, 255, 255, 0.04);
  }
  .empty {
    color: var(--text-secondary);
    padding: 50px 20px;
    text-align: center;
    border: 1px dashed rgba(255, 255, 255, 0.12);
    border-radius: 14px;
    background: rgba(14, 20, 36, 0.4);
    font-size: 14px;
  }
"##;

fn page(title: &str, body: &str, script: &str) -> String {
    format!(
        r##"<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>{title}</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>{STYLE}</style></head><body>
<header class="hud-nav">
  <a href="/" class="nav-brand">
    <div class="logo-icon">
      <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2">
        <path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"/>
        <path d="M12 8v8M8 12h8" stroke-width="1.5"/>
      </svg>
    </div>
    <div class="brand-text">
      <span class="brand-title">WARDEN</span>
      <span class="brand-badge">NEURAL DEFENSE GRID</span>
    </div>
  </a>
  <nav class="hud-tabs">
    <a href="/" class="hud-tab" id="tab-activity"><span class="hud-tab-idx">01</span> Activity</a>
    <a href="/settings" class="hud-tab" id="tab-settings"><span class="hud-tab-idx">02</span> Settings</a>
  </nav>
  <a class="hud-tab" href="/logout">Sign out</a>
  <div class="nav-status">
    <span class="radar-dot"></span>
    <span class="status-lbl" id="topStatus">GRID_ONLINE</span>
  </div>
</header>
<div class="layout-wrap">
{body}
</div>
<div id="toast" role="status" aria-live="polite"></div>
<script>
(function(){{
  const p = window.location.pathname;
  if(p === '/settings') {{
    document.getElementById('tab-settings')?.classList.add('active');
  }} else {{
    document.getElementById('tab-activity')?.classList.add('active');
  }}
}})();
{script}
</script></body></html>"##
    )
}

fn login_page() -> String {
    r##"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>WARDEN — administrator sign in</title>
<style>
:root{color-scheme:dark;--bg:#070a12;--panel:#101725;--ink:#eef4ff;--muted:#93a3ba;--line:#26334a;--cyan:#46e8f4;--violet:#9477ff;--red:#ff7189}
*{box-sizing:border-box}body{min-height:100vh;margin:0;display:grid;place-items:center;overflow:hidden;background:var(--bg);color:var(--ink);font:15px/1.5 Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
.scene{position:fixed;inset:0;overflow:hidden;background:radial-gradient(ellipse at 20% 15%,#19304e 0,transparent 38%),radial-gradient(ellipse at 85% 85%,#28184a 0,transparent 37%),linear-gradient(135deg,#090e19,#070a12 60%,#0e0d1c)}
.scene:before{content:"";position:absolute;inset:-40%;opacity:.17;background-image:linear-gradient(#7890b51a 1px,transparent 1px),linear-gradient(90deg,#7890b51a 1px,transparent 1px);background-size:54px 54px;transform:perspective(700px) rotateX(58deg) scale(1.5);mask-image:linear-gradient(transparent,#000 25%,#000 70%,transparent)}
.scene:after{content:"";position:absolute;width:360px;height:360px;left:calc(50% - 180px);top:calc(50% - 180px);border:1px solid #46e8f41a;border-radius:50%;box-shadow:0 0 0 48px #46e8f408,0 0 0 96px #46e8f405}
.backdrop{position:fixed;inset:0;display:grid;place-items:center;padding:22px;background:#03060c99;backdrop-filter:blur(14px) saturate(.75)}
.modal{position:relative;width:min(100%,440px);padding:34px 38px 28px;border:1px solid #52658166;border-radius:20px;background:linear-gradient(155deg,#141e2eeF,#0d1421f5);box-shadow:0 35px 110px #000a,0 0 45px #46e8f411;animation:arrive .35s cubic-bezier(.2,.8,.2,1) both}
@keyframes arrive{from{opacity:0;transform:translateY(12px) scale(.985)}to{opacity:1;transform:translateY(0) scale(1)}}
.brand{display:flex;align-items:center;gap:11px}.mark{width:40px;height:40px;display:grid;place-items:center;border:1px solid #46e8f44d;border-radius:12px;background:#46e8f410;color:var(--cyan);box-shadow:inset 0 0 18px #46e8f410}.mark svg{width:24px}.wordmark{font-weight:850;letter-spacing:.16em;font-size:13px}.tag{display:block;color:var(--muted);font-size:9px;letter-spacing:.16em;font-weight:700;margin-top:2px}
.eyebrow{margin:31px 0 7px;color:var(--cyan);font:700 10px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.17em}.eyebrow i{display:inline-block;width:7px;height:7px;margin-right:7px;border-radius:50%;background:var(--cyan);box-shadow:0 0 12px var(--cyan)}
h1{margin:0;font-size:30px;line-height:1.15;letter-spacing:-.04em}h1 span{color:var(--violet)}.intro{margin:11px 0 25px;color:var(--muted);font-size:13px}
label{display:block;margin:0 0 15px;color:#d8e1f0;font-size:12px;font-weight:650;letter-spacing:.02em}.input-wrap{position:relative;margin-top:7px}input{width:100%;height:46px;padding:0 13px;border:1px solid var(--line);border-radius:9px;outline:none;background:#090f1b;color:var(--ink);font:14px ui-monospace,SFMono-Regular,Menlo,monospace;transition:border-color .2s,box-shadow .2s}input:focus{border-color:#46e8f4a6;box-shadow:0 0 0 3px #46e8f41c}input[readonly]{color:#b7c4d8}
.show{position:absolute;right:8px;top:8px;height:30px;padding:0 8px;border:0;border-radius:6px;background:transparent;color:var(--muted);font:600 10px inherit;cursor:pointer}.show:hover{color:var(--ink)}.submit{width:100%;height:47px;margin-top:5px;border:1px solid #65f1f6;border-radius:9px;background:linear-gradient(105deg,#3bd5df,#79a8ff 55%,#9e7dff);color:#07111b;font:800 12px inherit;letter-spacing:.1em;cursor:pointer;box-shadow:0 8px 28px #46e8f426;transition:filter .2s,transform .2s}.submit:hover{filter:brightness(1.1);transform:translateY(-1px)}.submit:disabled{opacity:.6;cursor:wait;transform:none}
.error{min-height:20px;margin:10px 0 0;color:var(--red);font-size:12px;text-align:center}.foot{display:flex;align-items:center;justify-content:center;gap:7px;margin-top:20px;padding-top:17px;border-top:1px solid #26334a99;color:#7f91aa;font:9px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.12em}.lock{width:11px;height:11px;color:var(--cyan)}
@media(max-width:480px){.modal{padding:29px 23px 23px;border-radius:16px}h1{font-size:27px}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{animation-duration:.01ms!important;transition-duration:.01ms!important}}
</style></head><body>
<div class="scene" aria-hidden="true"></div>
<div class="backdrop">
  <main class="modal" role="dialog" aria-modal="true" aria-labelledby="title">
    <div class="brand"><div class="mark" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M12 2 3.5 6v5.8c0 5.1 3.5 8.8 8.5 10.2 5-1.4 8.5-5.1 8.5-10.2V6L12 2Z"/><path d="m8.5 12 2.2 2.2 4.8-5"/></svg></div><div class="wordmark">WARDEN<span class="tag">NEURAL DEFENSE GRID</span></div></div>
    <p class="eyebrow"><i></i>SECURE ADMIN ACCESS</p>
    <h1 id="title">Enter the <span>Grid</span></h1>
    <p class="intro">Authenticate to review activity and manage WARDEN's protection policies.</p>
    <form id="login-form" autocomplete="on">
      <label>Administrator<div class="input-wrap"><input name="username" value="Admin" readonly autocomplete="username"></div></label>
      <label for="password">Password<div class="input-wrap"><input id="password" name="password" type="password" required autofocus autocomplete="current-password" maxlength="256"><button class="show" id="show-password" type="button">SHOW</button></div></label>
      <button class="submit" id="submit" type="submit">AUTHENTICATE &amp; CONTINUE</button>
      <p class="error" id="error" role="alert" aria-live="polite"></p>
    </form>
    <div class="foot"><svg class="lock" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="3" y="7" width="10" height="7" rx="1.5"/><path d="M5 7V5a3 3 0 0 1 6 0v2"/></svg>LOCAL SESSION · PROTECTED ACCESS</div>
  </main>
</div>
<script>
const form=document.getElementById('login-form'),password=document.getElementById('password'),error=document.getElementById('error'),submit=document.getElementById('submit');
document.getElementById('show-password').addEventListener('click',function(){const show=password.type==='password';password.type=show?'text':'password';this.textContent=show?'HIDE':'SHOW';password.focus()});
form.addEventListener('submit',async function(event){event.preventDefault();error.textContent='';submit.disabled=true;submit.textContent='VERIFYING…';try{const response=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'Admin',password:password.value})});const data=await response.json();if(!response.ok||!data.ok)throw new Error(data.error||'Access denied. Check your password.');window.location.assign('/')}catch(e){error.textContent=e.message||'Could not reach WARDEN. Try again.';submit.disabled=false;submit.textContent='AUTHENTICATE & CONTINUE';password.focus();password.select()}});
</script></body></html>"##.to_string()
}

fn activity_page() -> String {
    let body = r##"<div class="page-header">
  <div class="page-tag">TRAFFIC INSPECTION // REAL-TIME INGESTION</div>
  <h1>WARDEN — observed links</h1>
  <div class="sub">Auto-refreshes every 3s · <span id="conn">connecting…</span></div>
</div>
<div class="stats" id="stats"></div>
<div id="list"><div class="empty">No observations yet. Copy a link, or run <code>python3 tools/simulate.py &lt;url&gt;</code>.</div></div>"##;
    let script = r##"
const COLORS=__COLORS__;
const esc=s=>{const d=document.createElement('div');d.textContent=s==null?'':String(s);return d.innerHTML};
async function tick(){
 try{
  const [st,rc]=await Promise.all([fetch('/api/stats').then(r=>r.json()),fetch('/api/recent?limit=60').then(r=>r.json())]);
  document.getElementById('conn').textContent='live sync';
  const s=st.store||{}, e=st.enforcement||{};
  const cells=[['observations',s.observations],['cached verdicts',s.cached_verdicts],['queued',s.queued],
               ['blocked domains',e.blocklist_size??0],['uptime s',st.uptime_s]];
  document.getElementById('stats').innerHTML=cells.map(([k,v])=>`<div class="stat"><b>${esc(v??0)}</b><span>${esc(k)}</span></div>`).join('');
  const rows=rc.items||[];
  if(!rows.length)return;
  document.getElementById('list').innerHTML=rows.map(r=>{
   const v=r.verdict||'pending',c=COLORS[v]||COLORS.unknown;
   return `<div class="card" style="border-left-color:${c[0]};box-shadow:-4px 0 16px ${c[0]}33">
     <div class="row"><span class="host">${esc(r.host||r.url_redacted||'(unknown)')}</span>
     <span class="pill" style="background:${c[1]};color:${c[0]};border:1px solid ${c[0]}55">${esc(v)}${r.risk_score!=null?' · '+esc(r.risk_score):''}</span></div>
     ${r.explanation?`<div class="exp">${esc(r.explanation)}</div>`:''}
     <div class="meta"><span>SRC: ${esc(r.source||'')}</span>${r.source_app?`<span>APP: ${esc(r.source_app)}</span>`:''}
     <span>DISP: ${esc(r.disposition||'')}</span><span>TIME: ${r.observed_at?new Date(r.observed_at*1000).toLocaleTimeString():''}</span></div></div>`;
  }).join('');
 }catch(e){document.getElementById('conn').textContent='disconnected'}
}
tick();setInterval(tick,3000);
"##
    .replace("__COLORS__", COLORS);
    page("WARDEN — activity", body, &script)
}

fn settings_page() -> String {
    let body = r##"<div class="page-header">
  <div class="page-tag">SECURITY ENFORCEMENT &amp; POLICY MATRIX</div>
  <h1>WARDEN — settings</h1>
  <div class="sub">Changes are written to <code>config.toml</code>. A running agent applies them within a few seconds.</div>
</div>

<div class="warn">
  <div class="warn-icon">⚠️</div>
  <div>
    <b>Blocking is browser-only.</b> Enforcement works inside Chrome/Edge/Brave
    via <code>declarativeNetRequest</code>. MV3 removed <code>webRequestBlocking</code>, so a normal extension cannot block
    any other way — native apps and other browsers are unaffected. Off by default.
  </div>
</div>

<div class="preset-bar">
  <span class="preset-label">⚡ Defense Presets:</span>
  <div class="preset-btns">
    <button type="button" class="btn-preset" id="p-max">🛡️ Max Defense</button>
    <button type="button" class="btn-preset" id="p-balanced">⚖️ Balanced (Recommended)</button>
    <button type="button" class="btn-preset" id="p-monitor">👁️ Passive Monitor</button>
  </div>
</div>

<form id="f" class="panel">

  <fieldset><legend>[ 01 // Enforcement &amp; Blocking ]</legend>
    <div class="opt master-opt">
      <input type="checkbox" id="enabled">
      <label for="enabled">
        <b class="opt-title">Enable blocking</b>
        <span class="hint">When on, sites matching the categories below are added to the block list the browser enforces.</span>
      </label>
      <span class="status-badge" id="armStatus">STANDBY</span>
    </div>

    <div class="opt">
      <label for="action">
        <span class="opt-title">Enforcement Action</span>
        <span class="hint">“block” removes the page; “warn” only raises a popup.</span>
      </label>
      <select id="action">
        <option value="block">block (terminate navigation)</option>
        <option value="warn">warn (alert popup only)</option>
      </select>
    </div>

    <div class="opt">
      <input type="checkbox" id="popup_on_block">
      <label for="popup_on_block">
        <span class="opt-title">Show a popup when something is blocked</span>
        <span class="hint">Default on. Renders security interception banner to user.</span>
      </label>
    </div>

    <div class="opt full">
      <label>
        <span class="opt-title">Categories to block</span>
        <span class="hint">Select threat categories flagged for automated interception.</span>
      </label>
      <div id="cats" class="cats-grid"></div>
    </div>

    <div class="opt full">
      <label for="custom_blocklist">
        <span class="opt-title">Always block these domains</span>
        <span class="hint">One per line. Accepts <code>example.com</code> or a full URL.</span>
      </label>
      <div class="terminal-box">
        <div class="terminal-bar">
          <span class="terminal-title">// CUSTOM_BLOCKLIST.CFG</span>
          <div class="hint" id="blcount"></div>
        </div>
        <textarea id="custom_blocklist" spellcheck="false" placeholder="example.com&#10;phishing-domain.xyz&#10;https://tracker.net/path"></textarea>
        <div class="terminal-foot">
          <span class="hint">Rules take effect within 1 poll cycle</span>
          <button type="button" class="btn-mini-day" id="cleanBl">Clean &amp; Dedupe</button>
        </div>
      </div>
    </div>

    <div class="opt full">
      <label>
        <span class="opt-title">Currently blocked</span>
        <span class="hint">Live snapshot of browser-enforced blocklist.</span>
      </label>
      <div class="blocked-chips" id="blockedList">—</div>
    </div>
  </fieldset>

  <fieldset><legend>[ 02 // System-Wide Blocking ]</legend>
    <div class="opt">
      <label>
        <span class="opt-title">Background sync service</span>
        <span class="hint" id="svcDetail">checking…</span>
      </label>
      <span class="status-badge" id="svcState">—</span>
    </div>

    <div class="opt">
      <label>
        <span class="opt-title">Write the block once</span>
        <span class="hint">Needs root. Installs nothing.</span>
      </label>
      <code id="cmdSync">sudo warden hosts --sync</code>
    </div>

    <div class="opt">
      <label>
        <span class="opt-title">Keep it in sync automatically</span>
        <span class="hint">Installs a root job that re-syncs every 60 seconds, so blocking survives with no extension at all.</span>
      </label>
      <code id="cmdSvc">sudo warden hosts --install-service</code>
    </div>

    <div class="opt">
      <label>
        <span class="opt-title">What is being requested</span>
        <span class="hint" id="dnsHint">run <code>warden dns --port 53</code> to record queries; blocking tells you what you stopped, this tells you what you did not.</span>
      </label>
      <span class="status-badge" id="dnsState">—</span>
    </div>
    <div class="opt full">
      <div id="dnsList" style="font:12px ui-monospace,Menlo,monospace;width:100%;max-height:180px;overflow:auto;line-height:1.6;color:#9fb3c8"></div>
    </div>

    <div class="opt">
      <label>
        <span class="opt-title">DNS-over-HTTPS</span>
        <span class="hint" id="dohHint">checking browsers…</span>
      </label>
      <span class="status-badge" id="dohState">—</span>
    </div>

    <div class="opt full">
      <label>
        <span class="opt-title">Break the DoH bootstrap</span>
        <span class="hint">A DoH client must resolve its own provider through the system resolver first. Sinking those hostnames closes the bypass — no root needed. Chrome’s default falls back to the system resolver, where blocking already applies.</span>
      </label>
      <code id="cmdDohSink">warden doh --sink</code>
    </div>

    <div class="opt">
      <input type="checkbox" id="dns_enabled">
      <label for="dns_enabled">
        <span class="opt-title">Local DNS resolver</span>
        <span class="hint">Wildcard blocking and query logging. Port 53 needs root; set a high port to try it safely.</span>
      </label>
    </div>

    <div class="opt">
      <input type="checkbox" id="dns_wildcard">
      <label for="dns_wildcard">
        <span class="opt-title">Block subdomains</span>
        <span class="hint">One entry covers every subdomain of it — the thing a hosts file cannot do.</span>
      </label>
    </div>

    <div class="opt">
      <input type="checkbox" id="dns_log">
      <label for="dns_log">
        <span class="opt-title">Log every query</span>
        <span class="hint">Blocked <i>and</i> allowed. This is how you see what is escaping.</span>
      </label>
    </div>

    <div class="opt">
      <input type="checkbox" id="sink_doh">
      <label for="sink_doh">
        <span class="opt-title">Sink DoH providers</span>
        <span class="hint">Break the DNS-over-HTTPS bootstrap. Deliberately trades DNS privacy for local filtering.</span>
      </label>
    </div>

    <div class="opt">
      <input type="checkbox" id="proxy_enabled">
      <label for="proxy_enabled">
        <span class="opt-title">Intercepting proxy</span>
        <span class="hint">Refuses a destination before any traffic flows. Nothing is decrypted; point clients at 127.0.0.1:8899.</span>
      </label>
    </div>

    <div class="opt full">
      <label>
        <span class="opt-title">Or turn Secure DNS off — most reliable</span>
        <span class="hint" id="dohRemedy">DoH protects DNS from your network operator; local filtering needs DNS visible locally. You cannot have both.</span>
      </label>
    </div>
  </fieldset>

  <fieldset><legend>[ 03 // Ingestion Channels ]</legend>
    <div class="opt">
      <input type="checkbox" id="ch_clipboard">
      <label for="ch_clipboard">
        <span class="opt-title">Clipboard Channel</span>
        <span class="hint">Observes URLs you copy. Passive clipboard hook.</span>
      </label>
    </div>

    <div class="opt">
      <input type="checkbox" id="ch_network">
      <label for="ch_network">
        <span class="opt-title">Network metadata</span>
        <span class="hint">Host-only: TLS hides the path and query, so this can never see a full URL.</span>
      </label>
    </div>

    <div class="opt">
      <input type="checkbox" id="ch_native">
      <label for="ch_native">
        <span class="opt-title">Native apps (allowlist)</span>
        <span class="hint">macOS needs Accessibility permission. Inert with an empty allowlist.</span>
      </label>
    </div>

    <div class="opt full">
      <label for="allowlist">
        <span class="opt-title">Allowed applications</span>
        <span class="hint">One per line. Only these applications are monitored by the native channel.</span>
      </label>
      <div class="terminal-box">
        <div class="terminal-bar">
          <span class="terminal-title">// ALLOWLISTED_APPS.CFG</span>
        </div>
        <textarea id="allowlist" spellcheck="false" placeholder="Microsoft Outlook&#10;Slack&#10;Telegram"></textarea>
      </div>
    </div>
  </fieldset>

  <fieldset><legend>[ 04 // Alerts &amp; Presentation ]</legend>
    <div class="opt">
      <input type="checkbox" id="quiet_mode">
      <label for="quiet_mode">
        <span class="opt-title">Quiet mode</span>
        <span class="hint">Benign verdicts never pop up. Default on.</span>
      </label>
    </div>

    <div class="opt">
      <label for="threshold">
        <span class="opt-title">Popup threshold</span>
        <span class="hint">Chosen by name, never by a raw score.</span>
      </label>
      <select id="threshold">
        <option value="all">all</option>
        <option value="suspicious">suspicious and above</option>
        <option value="malicious">malicious only</option>
        <option value="none">none</option>
      </select>
    </div>

    <div class="opt">
      <label for="popup_style">
        <span class="opt-title">Popup style</span>
        <span class="hint">“auto” uses a native dialog for severe verdicts.</span>
      </label>
      <select id="popup_style">
        <option value="auto">auto</option>
        <option value="dialog">dialog</option>
        <option value="notification">notification</option>
        <option value="console">console</option>
        <option value="none">none</option>
      </select>
    </div>
  </fieldset>

  <fieldset><legend>[ 05 // Privacy &amp; Cryptographic Storage ]</legend>
    <div class="opt">
      <input type="checkbox" id="store_full_urls_locally">
      <label for="store_full_urls_locally">
        <span class="opt-title">Store full URLs locally</span>
        <span class="hint">Off by default: only a SHA-256 hash is persisted.</span>
      </label>
    </div>

    <div class="opt">
      <input type="checkbox" id="strip_tracking_params">
      <label for="strip_tracking_params">
        <span class="opt-title">Strip tracking parameters</span>
        <span class="hint">Default on (utm_*, fbclid, …).</span>
      </label>
    </div>

    <div class="opt">
      <label for="retention_days">
        <span class="opt-title">Keep history for (days)</span>
        <span class="hint">Retention period before rolling cryptographic audit log pruning.</span>
      </label>
      <div class="stepper-wrap">
        <input type="number" id="retention_days" min="1" max="3650">
        <button type="button" class="btn-mini-day" data-set-days="7">7d</button>
        <button type="button" class="btn-mini-day" data-set-days="30">30d</button>
        <button type="button" class="btn-mini-day" data-set-days="90">90d</button>
        <button type="button" class="btn-mini-day" data-set-days="365">1y</button>
      </div>
    </div>
  </fieldset>

  <!-- Sticky Bottom Dock -->
  <div class="dock-bar">
    <div class="dock-left">
      <div class="ep-pill">
        <span style="color:var(--cyan-neon)">GATEWAY:</span>
        <span id="ep"></span>
      </div>
      <div class="dirty-badge" id="dirtyBadge">
        <span>●</span> <span id="dirtyText">Synced</span>
      </div>
    </div>
    <div class="dock-right">
      <button type="button" class="btn-glass" id="reload">Revert</button>
      <button type="submit" class="btn-cyber">Save settings</button>
    </div>
  </div>
</form>"##;

    let script = r##"
const CATS=['adult','phishing','malware_distribution','scam','blocked_by_policy','ml'];
const CAT_INFO = {
  adult: { label: 'Adult Content', desc: 'Pornographic & age-gated destinations', icon: '🔞', color: '#a855f7', rgb: '168,85,247' },
  phishing: { label: 'Phishing', desc: 'Credential harvesting & deceptive clones', icon: '🎣', color: '#ff3366', rgb: '255,51,102' },
  malware_distribution: { label: 'Malware Delivery', desc: 'Payload drops & exploit kits', icon: '☣️', color: '#ef4444', rgb: '239,68,68' },
  scam: { label: 'Financial Fraud', desc: 'Crypto scams & financial deception', icon: '⚠️', color: '#f59e0b', rgb: '245,158,11' },
  blocked_by_policy: { label: 'Policy Block', desc: 'Enterprise & administrative rules', icon: '🛡️', color: '#3b82f6', rgb: '59,130,246' },
  ml: { label: 'Neural AI Detector', desc: 'Machine learning heuristic flags', icon: '🤖', color: '#00f0ff', rgb: '0,240,255' }
};

const $=id=>document.getElementById(id);
const toast=(m,err)=>{
  const t=$('toast');
  t.textContent=(err?'❌ ':'✅ ')+m;
  t.className=err?'err':'';
  t.style.display='block';
  clearTimeout(t._timer);
  t._timer=setTimeout(()=>t.style.display='none',3500);
};

let cfg=null;

function updateArmedBadge(){
  const on = $('enabled').checked;
  const b = $('armStatus');
  if(b){
    b.textContent = on ? 'ENFORCING' : 'STANDBY';
    b.className = 'status-badge ' + (on ? 'armed' : '');
  }
}

function markDirty(){
  const b = $('dirtyBadge');
  const t = $('dirtyText');
  if(b && t){
    b.className = 'dirty-badge is-dirty';
    t.textContent = 'Unsaved Changes';
  }
}

function markSynced(){
  const b = $('dirtyBadge');
  const t = $('dirtyText');
  if(b && t){
    b.className = 'dirty-badge';
    t.textContent = 'Synced';
  }
}

let autoSaveTimer=null;
function queueAutoSave(){
  clearTimeout(autoSaveTimer);
  autoSaveTimer=setTimeout(()=>{
    autoSaveTimer=null;
    $('f').requestSubmit();
  },700);
}

function fill(c){
  cfg=c;
  $('enabled').checked=c.enforcement.enabled;
  $('action').value=c.enforcement.action;
  $('popup_on_block').checked=c.enforcement.popup_on_block;
  $('custom_blocklist').value=(c.enforcement.custom_blocklist||[]).join('\n');
  
  $('cats').innerHTML=CATS.map(k=>{
    const inf = CAT_INFO[k] || { label: k, desc: 'Automated threat rule', icon: '⚡', color: '#00f0ff', rgb: '0,240,255' };
    const checked = c.enforcement.block_categories.includes(k);
    return `<label class="cat-card ${checked?'active':''}" style="--cat-color:${inf.color};--cat-rgb:${inf.rgb}">
      <div class="cat-card-header">
        <span class="cat-card-title"><span>${inf.icon}</span> ${inf.label}</span>
        <input type="checkbox" class="cat" value="${k}" ${checked?'checked':''}>
      </div>
      <div class="cat-card-desc">${inf.desc}</div>
      <span class="cat-card-tag">${k}</span>
    </label>`;
  }).join('');

  $('ch_clipboard').checked=c.channels.clipboard.enabled;
  $('dns_enabled').checked=!!(c.dns&&c.dns.enabled);
  $('dns_wildcard').checked=!!(c.dns&&c.dns.wildcard_subdomains);
  $('dns_log').checked=!!(c.dns&&c.dns.log_queries);
  $('proxy_enabled').checked=!!(c.proxy&&c.proxy.enabled);
  $('sink_doh').checked=!!(c.enforcement&&c.enforcement.sink_doh_providers);
  $('ch_network').checked=c.channels.network.enabled;
  $('ch_native').checked=c.channels.native.enabled;
  $('allowlist').value=(c.channels.native.allowlist||[]).join('\n');
  $('quiet_mode').checked=c.presentation.quiet_mode;
  $('threshold').value=c.presentation.threshold;
  $('popup_style').value=c.presentation.popup_style;
  $('store_full_urls_locally').checked=c.privacy.store_full_urls_locally;
  $('strip_tracking_params').checked=c.privacy.strip_tracking_params;
  $('retention_days').value=c.storage.retention_days;
  $('ep').textContent='endpoint: '+(c.endpoint_url||'');
  fetch('/api/system').then(r=>r.json()).then(d=>{
    $('svcState').textContent=d.service_installed?'installed':'not installed';
    $('svcDetail').textContent=d.service_detail||'';
    if(d.sync_command) $('cmdSync').textContent=d.sync_command;
    if(d.install_command) $('cmdSvc').textContent=d.install_command;
    if(d.exe) { $('cmdSync').textContent='sudo '+d.exe+' hosts --sync';
                $('cmdSvc').textContent='sudo '+d.exe+' hosts --install-service'; }
    fetch('/api/dns').then(r=>r.json()).then(q=>{
      $('dnsState').textContent = q.total ? (q.blocked+' blocked / '+q.total) : 'no queries yet';
      if(!q.queries || !q.queries.length) return;
      $('dnsList').innerHTML = q.queries.map(function(e){
        var c = e.blocked ? '#ff5c7a' : '#5cd6a0';
        var tag = e.blocked ? 'BLOCK' : 'allow';
        return '<div style="color:'+c+'">'+tag+'  '+e.type.padEnd(5)+' '+escapeHtml(e.name)+'</div>';
      }).join('');
    }).catch(function(){});
    fetch('/api/doh').then(r=>r.json()).then(d=>{
      var hiding = d.browsers.filter(function(b){return b.hides_dns;});
      $('dohState').textContent = d.browsers.length ? (hiding.length+'/'+d.browsers.length+' hiding DNS') : 'no browsers found';
      if(hiding.length){
        $('dohHint').textContent = hiding.map(function(b){return b.browser+' ('+b.profile+', '+b.state+')';}).join(', ');
        $('dohRemedy').textContent = hiding[0].remedy + ' — DoH protects DNS from your network operator; local filtering needs DNS visible locally. You cannot have both.';
      } else if(d.browsers.length){
        $('dohHint').textContent = 'All detected browsers use the system resolver, so DNS blocking applies.';
      }
    }).catch(function(){});
  }).catch(()=>{ $('svcState').textContent='unavailable'; });
  
  updateArmedBadge();
  bl();
  markSynced();

  fetch('/api/blocklist').then(r=>r.json()).then(d=>{
    const list = d.domains||[];
    $('blockedList').innerHTML=list.length ? 
      list.map(dom=>`<span class="domain-chip">${dom}</span>`).join('') :
      '<span class="empty-chip">No domains actively blocked yet</span>';
  }).catch(()=>{});
}

function bl(){
  const lines=$('custom_blocklist').value.split('\n').map(s=>s.trim()).filter(Boolean);
  $('blcount').textContent=lines.length?lines.length+' entr'+(lines.length===1?'y':'ies'):'0 entries';
}

$('custom_blocklist').addEventListener('input',()=>{ bl(); markDirty(); });
$('enabled').addEventListener('change',()=>{ updateArmedBadge(); markDirty(); });
$('f').addEventListener('change',ev=>{
  if(ev.target && ev.target.classList.contains('cat')){
    const card = ev.target.closest('.cat-card');
    if(card) card.classList.toggle('active', ev.target.checked);
  }
  markDirty();
  queueAutoSave();
});

$('cleanBl')?.addEventListener('click',()=>{
  const lines = $('custom_blocklist').value.split('\n').map(s=>s.trim()).filter(Boolean);
  const deduped = Array.from(new Set(lines));
  $('custom_blocklist').value = deduped.join('\n');
  bl();
  markDirty();
  queueAutoSave();
  toast('Deduplicated blocklist: '+deduped.length+' unique rules');
});

document.querySelectorAll('[data-set-days]').forEach(btn=>{
  btn.addEventListener('click',()=>{
    $('retention_days').value = btn.getAttribute('data-set-days');
    markDirty();
    queueAutoSave();
  });
});

// Presets
$('p-max')?.addEventListener('click',()=>{
  $('enabled').checked = true;
  $('action').value = 'block';
  $('popup_on_block').checked = true;
  document.querySelectorAll('.cat').forEach(c=>{
    c.checked = true;
    c.closest('.cat-card')?.classList.add('active');
  });
  $('threshold').value = 'suspicious';
  $('quiet_mode').checked = true;
  $('strip_tracking_params').checked = true;
  $('store_full_urls_locally').checked = false;
  updateArmedBadge();
  markDirty();
  queueAutoSave();
  toast('Applied Max Defense Preset');
});

$('p-balanced')?.addEventListener('click',()=>{
  $('enabled').checked = true;
  $('action').value = 'block';
  $('popup_on_block').checked = true;
  const targets = ['phishing', 'malware_distribution', 'scam'];
  document.querySelectorAll('.cat').forEach(c=>{
    const want = targets.includes(c.value);
    c.checked = want;
    c.closest('.cat-card')?.classList.toggle('active', want);
  });
  $('threshold').value = 'suspicious';
  $('quiet_mode').checked = true;
  updateArmedBadge();
  markDirty();
  queueAutoSave();
  toast('Applied Balanced Preset');
});

$('p-monitor')?.addEventListener('click',()=>{
  $('enabled').checked = false;
  $('action').value = 'warn';
  $('threshold').value = 'all';
  $('quiet_mode').checked = false;
  updateArmedBadge();
  markDirty();
  queueAutoSave();
  toast('Applied Passive Monitor Preset');
});

$('reload').addEventListener('click',()=>load());

async function load(){
  try {
    fill(await fetch('/api/config').then(r=>r.json()));
  } catch(e) {
    toast('Failed to load configuration', true);
  }
}

$('f').addEventListener('submit',async ev=>{
  ev.preventDefault();
  clearTimeout(autoSaveTimer);
  autoSaveTimer=null;
  const body=JSON.parse(JSON.stringify(cfg));
  body.enforcement.enabled=$('enabled').checked;
  body.enforcement.action=$('action').value;
  body.enforcement.popup_on_block=$('popup_on_block').checked;
  body.enforcement.block_categories=[...document.querySelectorAll('.cat:checked')].map(x=>x.value);
  body.enforcement.custom_blocklist=$('custom_blocklist').value.split('\n').map(s=>s.trim()).filter(Boolean);
  body.proxy.enabled=$('proxy_enabled').checked;
  body.dns.enabled=$('dns_enabled').checked;
  body.dns.wildcard_subdomains=$('dns_wildcard').checked;
  body.dns.log_queries=$('dns_log').checked;
  body.enforcement.sink_doh_providers=$('sink_doh').checked;
  body.channels.clipboard.enabled=$('ch_clipboard').checked;
  body.channels.network.enabled=$('ch_network').checked;
  body.channels.native.enabled=$('ch_native').checked;
  body.channels.native.allowlist=$('allowlist').value.split('\n').map(s=>s.trim()).filter(Boolean);
  body.presentation.quiet_mode=$('quiet_mode').checked;
  body.presentation.threshold=$('threshold').value;
  body.presentation.popup_style=$('popup_style').value;
  body.privacy.store_full_urls_locally=$('store_full_urls_locally').checked;
  body.privacy.strip_tracking_params=$('strip_tracking_params').checked;
  body.storage.retention_days=parseInt($('retention_days').value,10)||30;

  try {
    const r=await fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const j=await r.json();
    if(r.ok){
      toast('Saved — the agent applies this within a few seconds');
      cfg=body;
      markSynced();
    } else {
      toast('Rejected: '+(j.error||r.status),true);
    }
  } catch(e) {
    toast('Network error saving configuration', true);
  }
});

load();
"##;

    page("WARDEN — settings", body, &script)
}

fn send(stream: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn config_path() -> PathBuf {
    CONFIG_PATH
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_else(crate::config::default_config_path)
}

fn config_json() -> Value {
    let cfg = crate::config::Config::load(Some(&config_path())).unwrap_or_default();
    let endpoint_url = cfg.endpoint.base_url.clone();
    let mut v = serde_json::to_value(&cfg).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        obj.insert("endpoint_url".into(), json!(endpoint_url));
    }
    v
}

/// Reject values that would silently misbehave.
fn validate_config(v: &Value) -> Result<(), String> {
    let get = |path: &[&str]| -> Option<String> {
        let mut cur = v;
        for k in path {
            cur = cur.get(k)?;
        }
        cur.as_str().map(str::to_string)
    };
    if let Some(t) = get(&["presentation", "threshold"]) {
        if !["all", "suspicious", "malicious", "none"].contains(&t.as_str()) {
            return Err(format!("invalid threshold {t:?}"));
        }
    }
    if let Some(s) = get(&["presentation", "popup_style"]) {
        if !["auto", "dialog", "notification", "console", "none"].contains(&s.as_str()) {
            return Err(format!("invalid popup_style {s:?}"));
        }
    }
    if let Some(a) = get(&["enforcement", "action"]) {
        if !["block", "warn"].contains(&a.as_str()) {
            return Err(format!("invalid enforcement action {a:?}"));
        }
    }
    if let Some(d) = v
        .get("storage")
        .and_then(|s| s.get("retention_days"))
        .and_then(|d| d.as_i64())
    {
        if !(1..=3650).contains(&d) {
            return Err(format!("retention_days {d} is outside 1..3650"));
        }
    }
    Ok(())
}

fn save_config(v: &Value) -> Result<String, String> {
    validate_config(v)?;
    let mut clean = v.clone();
    if let Some(obj) = clean.as_object_mut() {
        obj.remove("endpoint_url"); // read-only, not part of the schema
    }
    let cfg: crate::config::Config =
        serde_json::from_value(clean).map_err(|e| format!("could not interpret settings: {e}"))?;
    let path = config_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let text = toml::to_string_pretty(&cfg).map_err(|e| format!("serialize: {e}"))?;
    let header = "# WARDEN configuration — managed by the settings page at /settings.\n\
                  # Comments are not preserved when the settings page saves.\n\n";
    std::fs::write(&path, format!("{header}{text}"))
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(path.display().to_string())
}

fn verify_admin_password(username: &str, password: &str, password_hash: &str) -> bool {
    if username != "Admin" {
        return false;
    }
    let Ok(parsed_hash) = PasswordHash::new(password_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok()
}

fn create_admin_session() -> Option<String> {
    let token = uuid::Uuid::new_v4().to_string();
    let mut guard = ADMIN_SESSIONS.lock().ok()?;
    let sessions = guard.get_or_insert_with(HashMap::new);
    let now = Instant::now();
    sessions.retain(|_, expires| *expires > now);
    sessions.insert(token.clone(), now + ADMIN_SESSION_TTL);
    Some(token)
}

fn valid_admin_session(cookie_header: &str) -> bool {
    let token = cookie_header
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == "warden_session").then_some(value));
    let Some(token) = token else { return false };
    let Ok(mut guard) = ADMIN_SESSIONS.lock() else {
        return false;
    };
    let Some(sessions) = guard.as_mut() else {
        return false;
    };
    let now = Instant::now();
    sessions.retain(|_, expires| *expires > now);
    sessions.get(token).is_some_and(|expires| *expires > now)
}

fn revoke_admin_session(cookie_header: &str) {
    let token = cookie_header
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == "warden_session").then_some(value));
    if let (Some(token), Ok(mut guard)) = (token, ADMIN_SESSIONS.lock()) {
        if let Some(sessions) = guard.as_mut() {
            sessions.remove(token);
        }
    }
}

fn send_login_success(stream: &mut TcpStream, token: &str) {
    let body = br#"{"ok":true}"#;
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nSet-Cookie: warden_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}\r\nConnection: close\r\n\r\n",
        body.len(),
        ADMIN_SESSION_TTL.as_secs()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn send_login_failure(stream: &mut TcpStream) {
    let body = br#"{"ok":false,"error":"Incorrect administrator password."}"#;
    send(
        stream,
        "401 Unauthorized",
        "application/json; charset=utf-8",
        body,
    );
}

fn redirect_to_login(stream: &mut TcpStream) {
    let response = "HTTP/1.1 303 See Other\r\nLocation: /login\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn send_logout(stream: &mut TcpStream) {
    let response = "HTTP/1.1 303 See Other\r\nLocation: /login\r\nSet-Cookie: warden_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn handle(mut stream: TcpStream, store: &Store) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
        return;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    // Headers — we only need Content-Length.
    let mut content_length = 0usize;
    let mut cookie = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            break;
        }
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        }
        if line.to_ascii_lowercase().starts_with("cookie:") {
            cookie = line
                .split_once(':')
                .map(|(_, value)| value.trim().to_string())
                .unwrap_or_default();
        }
    }
    let mut body = vec![0u8; content_length.min(1 << 20)];
    if content_length > 0 {
        let _ = reader.read_exact(&mut body);
    }

    let route = path.split('?').next().unwrap_or("/");
    let password_hash = match ADMIN_PASSWORD_HASH.lock() {
        Ok(hash) => hash.clone(),
        Err(_) => {
            send(
                &mut stream,
                "500 Internal Server Error",
                "text/plain; charset=utf-8",
                b"authentication unavailable",
            );
            return;
        }
    };

    if route == "/login" && method == "GET" {
        if password_hash.is_some() {
            let html = login_page();
            send(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                html.as_bytes(),
            );
        } else {
            send(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                b"authentication is not configured",
            );
        }
        return;
    }
    if route == "/login" && method == "POST" {
        let credentials = serde_json::from_slice::<Value>(&body).ok();
        let username = credentials
            .as_ref()
            .and_then(|v| v.get("username"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let password = credentials
            .as_ref()
            .and_then(|v| v.get("password"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if password.len() > 256 {
            send_login_failure(&mut stream);
            return;
        }
        if let Some(hash) = password_hash.as_deref() {
            if verify_admin_password(username, password, hash) {
                if let Some(token) = create_admin_session() {
                    send_login_success(&mut stream, &token);
                } else {
                    send(
                        &mut stream,
                        "500 Internal Server Error",
                        "application/json; charset=utf-8",
                        br#"{"error":"session unavailable"}"#,
                    );
                }
            } else {
                send_login_failure(&mut stream);
            }
        } else {
            send(
                &mut stream,
                "404 Not Found",
                "application/json; charset=utf-8",
                br#"{"error":"login is not configured"}"#,
            );
        }
        return;
    }
    if route == "/logout" {
        revoke_admin_session(&cookie);
        send_logout(&mut stream);
        return;
    }
    if password_hash.is_some() && !valid_admin_session(&cookie) {
        if method == "GET" && (route == "/" || route == "/settings") {
            redirect_to_login(&mut stream);
        } else {
            send(
                &mut stream,
                "401 Unauthorized",
                "application/json; charset=utf-8",
                br#"{"error":"authentication required"}"#,
            );
        }
        return;
    }

    match (method.as_str(), route) {
        ("GET", "/") => {
            let html = activity_page();
            send(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                html.as_bytes(),
            );
        }
        ("GET", "/settings") => {
            let html = settings_page();
            send(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                html.as_bytes(),
            );
        }
        ("GET", "/api/stats") => {
            let b = json!({ "store": store.counters() }).to_string();
            send(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                b.as_bytes(),
            );
        }
        ("GET", "/api/recent") => {
            let limit = path
                .split("limit=")
                .nth(1)
                .and_then(|v| v.split('&').next())
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(60)
                .clamp(1, 500);
            let b = json!({ "items": store.recent(limit) }).to_string();
            send(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                b.as_bytes(),
            );
        }
        ("GET", "/api/config") => {
            let b = config_json().to_string();
            send(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                b.as_bytes(),
            );
        }
        ("POST", "/api/config") => match serde_json::from_slice::<Value>(&body) {
            Err(e) => {
                let b = json!({ "error": format!("invalid JSON: {e}") }).to_string();
                send(
                    &mut stream,
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    b.as_bytes(),
                );
            }
            Ok(v) => match save_config(&v) {
                Ok(path) => {
                    crate::log_info!("dashboard", "settings saved to {path}");
                    let b = json!({ "ok": true, "path": path }).to_string();
                    send(
                        &mut stream,
                        "200 OK",
                        "application/json; charset=utf-8",
                        b.as_bytes(),
                    );
                }
                Err(e) => {
                    crate::log_warn!("dashboard", "settings rejected: {e}");
                    let b = json!({ "error": e }).to_string();
                    send(
                        &mut stream,
                        "400 Bad Request",
                        "application/json; charset=utf-8",
                        b.as_bytes(),
                    );
                }
            },
        },
        ("GET", "/api/doh") => {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
            let found = crate::doh::detect_browsers(std::path::Path::new(&home));
            let browsers: Vec<_> = found
                .iter()
                .map(|b| {
                    json!({
                        "browser": b.browser,
                        "profile": b.profile,
                        "state": b.state.as_str(),
                        "hides_dns": b.state.hides_dns(),
                        "remedy": b.remedy,
                        "template": b.template,
                    })
                })
                .collect();
            let b = json!({
                "providers": crate::doh::DOH_PROVIDERS.len(),
                "browsers": browsers,
            })
            .to_string();
            send(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                b.as_bytes(),
            );
        }
        ("GET", "/api/dns") => {
            // The DNS server is a separate process, so read what it persisted.
            let entries = crate::dns::read_query_log(60);
            let blocked = entries.iter().filter(|e| e.blocked).count();
            let queries: Vec<_> = entries
                .iter()
                .take(40)
                .map(|e| json!({"name": e.name, "type": e.qtype, "blocked": e.blocked}))
                .collect();
            let b = json!({
                "total": entries.len(),
                "blocked": blocked,
                "queries": queries,
            })
            .to_string();
            send(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                b.as_bytes(),
            );
        }
        ("GET", "/api/system") => {
            let st = crate::service::status();
            let exe = std::env::current_exe()
                .ok()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "warden".into());
            let b = json!({
                "service_installed": st.installed,
                "service_path": st.path,
                "service_detail": st.detail,
                "exe": exe,
                "doh_caveat": "Hosts blocking is bypassed by DNS-over-HTTPS (Chrome Secure DNS); the browser extension covers that case.",
            })
            .to_string();
            send(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                b.as_bytes(),
            );
        }
        (_, "/api/blocklist") => {
            let bl =
                crate::enforcement::Blocklist::load(crate::enforcement::Blocklist::default_path());
            let b = json!({ "domains": bl.domains() }).to_string();
            send(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                b.as_bytes(),
            );
        }
        _ => send(
            &mut stream,
            "404 Not Found",
            "application/json; charset=utf-8",
            br#"{"error":"not found"}"#,
        ),
    }
}

/// Blocking serve loop. `config_path` is where `/settings` writes.
pub fn serve(
    store: &Store,
    host: &str,
    port: u16,
    config_path_arg: Option<PathBuf>,
) -> std::io::Result<()> {
    if let Ok(mut slot) = CONFIG_PATH.lock() {
        *slot = config_path_arg.clone();
    }
    // The dashboard and native-messaging host share one credential file so
    // both administrator entry points enforce the same password.
    let password_file = crate::config::data_dir().join("admin_password.hash");
    let password_hash = match std::fs::read_to_string(&password_file) {
        Ok(hash) if !hash.trim().is_empty() => Some(hash.trim().to_string()),
        Ok(_) => None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if let Ok(mut slot) = ADMIN_PASSWORD_HASH.lock() {
        *slot = password_hash.clone();
    }
    let listener = TcpListener::bind((host, port))?;
    crate::log_info!(
        "dashboard",
        "listening on http://{host}:{port} (admin authentication: {}, settings at /settings)",
        if password_hash.is_some() {
            "enabled"
        } else {
            "disabled"
        }
    );
    for stream in listener.incoming() {
        match stream {
            Ok(s) => handle(s, store),
            Err(e) => crate::log_debug!("dashboard", "connection error: {e}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_settings() {
        for bad in [
            json!({"presentation": {"threshold": "banana"}}),
            json!({"enforcement": {"action": "nuke"}}),
            json!({"presentation": {"popup_style": "hologram"}}),
            json!({"storage": {"retention_days": 0}}),
            json!({"storage": {"retention_days": 99999}}),
        ] {
            assert!(validate_config(&bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn accepts_valid_settings() {
        let good = json!({
            "presentation": {"threshold": "malicious", "popup_style": "dialog"},
            "enforcement": {"action": "block"},
            "storage": {"retention_days": 30}
        });
        assert!(validate_config(&good).is_ok());
    }

    #[test]
    fn round_trip_through_json_and_toml_preserves_settings() {
        let v = json!({
            "enforcement": {
                "enabled": true,
                "action": "block",
                "block_categories": ["adult"],
                "popup_on_block": true,
                "custom_blocklist": ["always.example"]
            }
        });
        let cfg: crate::config::Config = serde_json::from_value(v).unwrap();
        let text = toml::to_string_pretty(&cfg).unwrap();
        let back: crate::config::Config = toml::from_str(&text).unwrap();
        assert!(back.enforcement.enabled);
        assert_eq!(back.enforcement.block_categories, vec!["adult".to_string()]);
        assert_eq!(
            back.enforcement.custom_blocklist,
            vec!["always.example".to_string()]
        );
    }

    #[test]
    fn enforcement_is_off_in_the_default_config() {
        // SRS C-06: the agent must not change the user's data path by default.
        assert!(!crate::config::Config::default().enforcement.enabled);
    }

    #[test]
    fn both_pages_render() {
        assert!(activity_page().contains("observed links"));
        let s = settings_page();
        assert!(s.contains("Enable blocking"));
        assert!(s.contains("Blocking is browser-only"));
        assert!(s.contains("System-Wide Blocking"));
        assert!(s.contains("What is being requested"));
        for id in [
            "proxy_enabled",
            "dns_enabled",
            "dns_wildcard",
            "dns_log",
            "sink_doh",
        ] {
            assert!(s.contains(&format!("id=\"{id}\"")), "missing #{id}");
            // A control with no JS wiring silently discards the user's choice.
            assert!(
                s.matches(&format!("$('{id}')")).count() >= 2,
                "#{id} is rendered but not read or written by the form JS"
            );
        }
        for id in ["dohState", "dohHint", "dohRemedy", "cmdDohSink"] {
            assert!(s.contains(&format!("id=\"{id}\"")), "missing #{id}");
        }
        assert!(s.contains("DNS-over-HTTPS"));
        for id in ["dnsList", "dnsState", "dnsHint"] {
            assert!(s.contains(&format!("id=\"{id}\"")), "missing #{id}");
        }
        assert!(s.contains("DNS-over-HTTPS"));
        // The panel's JS binds these ids; a rename would silently break it.
        for id in ["svcState", "svcDetail", "cmdSync", "cmdSvc"] {
            assert!(s.contains(&format!("id=\"{id}\"")), "missing #{id}");
        }
    }
}
