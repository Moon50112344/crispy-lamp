import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import { spawn, spawnSync, ChildProcess } from 'node:child_process';
import { serverLogger } from './logger';

export interface VncDesktopStatus {
  available: boolean;
  running: boolean;
  host: string;
  port: number;
  display: string;
  desktop: string;
  binary: string | null;
  error?: string;
}

const DEFAULT_VNC_DISPLAY = ':1';
const DEFAULT_VNC_PORT = 5901;

export class VncDesktopService {
  private xServerProc: ChildProcess | null = null;
  private wmProc: ChildProcess | null = null;
  private startingPromise: Promise<VncDesktopStatus> | null = null;
  private binaryPath: string | null = null;
  private desktopConfigured = false;

  constructor() {
    this.binaryPath = this.detectVncServerBinary();
  }

  public detectVncServerBinary(): string | null {
    const candidates = ['/usr/bin/Xtigervnc', '/usr/bin/Xvnc', '/usr/local/bin/Xvnc'];
    for (const candidate of candidates) {
      if (fs.existsSync(candidate)) {
        return candidate;
      }
    }
    return null;
  }

  public async isPortOpen(port = DEFAULT_VNC_PORT, host = '127.0.0.1', timeoutMs = 400): Promise<boolean> {
    return new Promise((resolve) => {
      const sock = new net.Socket();
      let settled = false;
      const done = (ok: boolean) => {
        if (settled) return;
        settled = true;
        sock.destroy();
        resolve(ok);
      };
      sock.setTimeout(timeoutMs);
      sock.once('connect', () => done(true));
      sock.once('timeout', () => done(false));
      sock.once('error', () => done(false));
      sock.connect(port, host);
    });
  }

  private cleanStaleXLock(displayNum = '1'): void {
    const lockFile = `/tmp/.X${displayNum}-lock`;
    const sockFile = `/tmp/.X11-unix/X${displayNum}`;
    try {
      if (fs.existsSync(lockFile)) {
        const pidStr = fs.readFileSync(lockFile, 'utf8').trim();
        const pid = Number(pidStr);
        let alive = false;
        if (Number.isInteger(pid) && pid > 0) {
          try {
            process.kill(pid, 0);
            alive = true;
          } catch {
            alive = false;
          }
        }
        if (!alive) {
          fs.unlinkSync(lockFile);
          if (fs.existsSync(sockFile)) {
            fs.unlinkSync(sockFile);
          }
        }
      }
    } catch {
      // ignore stale lock cleanup warnings
    }
  }

  private ensureXfwmNoCompositor(): void {
    try {
      const home = process.env.HOME || '/root';
      const xfconfDir = path.join(home, '.config', 'xfce4', 'xfconf', 'xfce-perchannel-xml');
      const xfwmXml = path.join(xfconfDir, 'xfwm4.xml');
      if (!fs.existsSync(xfwmXml)) {
        fs.mkdirSync(xfconfDir, { recursive: true });
        fs.writeFileSync(
          xfwmXml,
          `<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfwm4" version="1.0">
  <property name="general" type="empty">
    <property name="use_compositing" type="bool" value="false"/>
  </property>
</channel>
`,
          'utf8'
        );
      }
    } catch {
      // non-fatal
    }
  }

  public configureXfceDesktopEnvironment(force = false): void {
    if (this.desktopConfigured && !force) return;
    this.desktopConfigured = true;

    try {
      const home = process.env.HOME || '/root';

      // 1. Container-safe Chromium launcher wrapper (UID 0 requires --no-sandbox & --disable-dev-shm-usage)
      const wrapperPath = '/usr/local/bin/chromium-desktop';
      if (fs.existsSync('/usr/bin/chromium')) {
        fs.writeFileSync(
          wrapperPath,
          `#!/bin/sh
exec /usr/bin/chromium --no-sandbox --disable-dev-shm-usage --no-first-run --test-type "$@"
`,
          { mode: 0o755 }
        );
      }

      // 2. Patch system chromium.desktop so Applications Menu & launchers work as root
      const sysChromiumDesktop = '/usr/share/applications/chromium.desktop';
      if (fs.existsSync(sysChromiumDesktop) && fs.existsSync(wrapperPath)) {
        const raw = fs.readFileSync(sysChromiumDesktop, 'utf8');
        const patched = raw.replace(/^Exec=\/usr\/bin\/chromium/gm, 'Exec=/usr/local/bin/chromium-desktop');
        if (patched !== raw) {
          fs.writeFileSync(sysChromiumDesktop, patched, 'utf8');
        }
      }

      // 3. Configure default XFCE4 helpers (Web Browser -> Chromium, Terminal -> xfce4-terminal)
      const xfceConfigDir = path.join(home, '.config', 'xfce4');
      const localHelpersDir = path.join(home, '.local', 'share', 'xfce4', 'helpers');
      fs.mkdirSync(xfceConfigDir, { recursive: true });
      fs.mkdirSync(localHelpersDir, { recursive: true });
      fs.writeFileSync(
        path.join(localHelpersDir, 'moon-chromium.desktop'),
        `[Desktop Entry]
Version=1.0
Type=X-XFCE-Helper
Name=Chromium Web Browser
StartupNotify=false
Icon=chromium
X-XFCE-Binaries=chromium-desktop;chromium;
X-XFCE-Category=WebBrowser
X-XFCE-Commands=/usr/local/bin/chromium-desktop %s;
X-XFCE-CommandsWithParameter=/usr/local/bin/chromium-desktop %s;
`,
        'utf8'
      );
      fs.writeFileSync(
        path.join(xfceConfigDir, 'helpers.rc'),
        `WebBrowser=moon-chromium
FileManager=Thunar
TerminalEmulator=xfce4-terminal
`,
        'utf8'
      );

      // 4. Configure XFCE4 keyboard shortcuts (F2 Run/AppFinder, F3 AppFinder, F4 Terminal, Ctrl+Shift+Esc Task Manager)
      const xfconfDir = path.join(xfceConfigDir, 'xfconf', 'xfce-perchannel-xml');
      fs.mkdirSync(xfconfDir, { recursive: true });
      const shortcutsXmlPath = path.join(xfconfDir, 'xfce4-keyboard-shortcuts.xml');
      if (!fs.existsSync(shortcutsXmlPath) || !fs.readFileSync(shortcutsXmlPath, 'utf8').includes('xfce4-taskmanager')) {
        fs.writeFileSync(
          shortcutsXmlPath,
          `<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfce4-keyboard-shortcuts" version="1.0">
  <property name="commands" type="empty">
    <property name="custom" type="empty">
      <property name="override" type="bool" value="true"/>
      <property name="F2" type="string" value="xfce4-appfinder --collapsed"/>
      <property name="F3" type="string" value="xfce4-appfinder"/>
      <property name="F4" type="string" value="xfce4-terminal"/>
      <property name="&lt;Alt&gt;F1" type="string" value="xfce4-popup-applicationsmenu"/>
      <property name="&lt;Alt&gt;F2" type="string" value="xfce4-appfinder --collapsed"/>
      <property name="&lt;Alt&gt;F3" type="string" value="xfce4-appfinder"/>
      <property name="Super_L" type="string" value="xfce4-popup-applicationsmenu"/>
      <property name="&lt;Primary&gt;&lt;Shift&gt;Escape" type="string" value="xfce4-taskmanager"/>
      <property name="&lt;Primary&gt;&lt;Alt&gt;t" type="string" value="xfce4-terminal"/>
      <property name="&lt;Primary&gt;&lt;Alt&gt;b" type="string" value="/usr/local/bin/chromium-desktop"/>
      <property name="&lt;Primary&gt;&lt;Alt&gt;f" type="string" value="thunar"/>
      <property name="Print" type="string" value="xfce4-screenshooter"/>
    </property>
  </property>
</channel>
`,
          'utf8'
        );
      }

      // 5. Populate Desktop shortcuts for Chromium & full GUI utilities (not just Terminal)
      const desktopDir = path.join(home, 'Desktop');
      fs.mkdirSync(desktopDir, { recursive: true });

      const launchers: Array<{ file: string; name: string; exec: string; icon: string; comment: string; bin: string }> = [
        {
          file: 'chromium-browser.desktop',
          name: 'Chromium Browser',
          exec: '/usr/local/bin/chromium-desktop',
          icon: 'chromium',
          comment: 'Browse the web with Chromium',
          bin: '/usr/bin/chromium',
        },
        {
          file: 'task-manager.desktop',
          name: 'Task Manager',
          exec: 'xfce4-taskmanager',
          icon: 'utilities-system-monitor',
          comment: 'View processes, CPU & memory (Ctrl+Shift+Esc)',
          bin: '/usr/bin/xfce4-taskmanager',
        },
        {
          file: 'app-finder.desktop',
          name: 'All Applications (F3)',
          exec: 'xfce4-appfinder',
          icon: 'system-search',
          comment: 'Search and run installed applications (F2 / F3)',
          bin: '/usr/bin/xfce4-appfinder',
        },
        {
          file: 'mousepad.desktop',
          name: 'Text Editor',
          exec: 'mousepad',
          icon: 'accessories-text-editor',
          comment: 'Edit code and configuration files',
          bin: '/usr/bin/mousepad',
        },
        {
          file: 'engrampa.desktop',
          name: 'Archive Manager',
          exec: 'engrampa',
          icon: 'accessories-archiver',
          comment: 'Extract and create ZIP, TAR, and 7z archives',
          bin: '/usr/bin/engrampa',
        },
        {
          file: 'galculator.desktop',
          name: 'Calculator',
          exec: 'galculator',
          icon: 'accessories-calculator',
          comment: 'Scientific and desktop calculator',
          bin: '/usr/bin/galculator',
        },
        {
          file: 'ristretto.desktop',
          name: 'Image Viewer',
          exec: 'ristretto',
          icon: 'multimedia-photo-viewer',
          comment: 'Open and inspect images',
          bin: '/usr/bin/ristretto',
        },
        {
          file: 'terminal.desktop',
          name: 'Terminal (F4)',
          exec: 'xfce4-terminal',
          icon: 'utilities-terminal',
          comment: 'Open command-line terminal',
          bin: '/usr/bin/xfce4-terminal',
        },
      ];

      for (const item of launchers) {
        if (!fs.existsSync(item.bin)) continue;
        const dest = path.join(desktopDir, item.file);
        fs.writeFileSync(
          dest,
          `[Desktop Entry]
Version=1.0
Type=Application
Name=${item.name}
Comment=${item.comment}
Exec=${item.exec}
Icon=${item.icon}
Terminal=false
StartupNotify=true
`,
          { mode: 0o755 }
        );
      }

      // Ensure xfdesktop displays desktop icons without untrusted prompt warnings when possible
      const desktopXmlPath = path.join(xfconfDir, 'xfce4-desktop.xml');
      if (!fs.existsSync(desktopXmlPath)) {
        fs.writeFileSync(
          desktopXmlPath,
          `<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfce4-desktop" version="1.0">
  <property name="desktop-icons" type="empty">
    <property name="style" type="int" value="2"/>
    <property name="icon-size" type="uint" value="44"/>
    <property name="file-icons" type="empty">
      <property name="show-home" type="bool" value="true"/>
      <property name="show-filesystem" type="bool" value="true"/>
      <property name="show-trash" type="bool" value="false"/>
    </property>
  </property>
</channel>
`,
          'utf8'
        );
      }
    } catch (err) {
      serverLogger.warn('noVNC', `XFCE4 desktop app setup notice: ${err}`);
    }
  }

  private isXfceAlreadyRunning(): boolean {
    if (this.wmProc && !this.wmProc.killed && this.wmProc.exitCode === null) {
      return true;
    }
    try {
      const res = spawnSync('pgrep', ['-u', process.env.USER || 'root', '-x', 'xfce4-session'], {
        stdio: 'ignore',
        timeout: 800,
      });
      return res.status === 0;
    } catch {
      return false;
    }
  }

  public async ensureDebianVncDesktop(): Promise<VncDesktopStatus> {
    if (this.startingPromise) {
      return this.startingPromise;
    }
    this.startingPromise = this.startInternal().finally(() => {
      this.startingPromise = null;
    });
    return this.startingPromise;
  }

  private async startInternal(): Promise<VncDesktopStatus> {
    this.configureXfceDesktopEnvironment();
    this.binaryPath = this.detectVncServerBinary();
    if (!this.binaryPath) {
      return {
        available: false,
        running: false,
        host: '127.0.0.1',
        port: DEFAULT_VNC_PORT,
        display: DEFAULT_VNC_DISPLAY,
        desktop: 'XFCE4',
        binary: null,
        error: 'Xtigervnc/Xvnc binary is not installed in container.',
      };
    }

    const alreadyUp = await this.isPortOpen(DEFAULT_VNC_PORT, '127.0.0.1', 400);
    if (alreadyUp) {
      this.ensureXfceSessionRunning();
      return {
        available: true,
        running: true,
        host: '127.0.0.1',
        port: DEFAULT_VNC_PORT,
        display: DEFAULT_VNC_DISPLAY,
        desktop: 'XFCE4 (Xtigervnc)',
        binary: this.binaryPath,
      };
    }

    this.cleanStaleXLock('1');

    try {
      const logOut = fs.openSync('/tmp/xtigervnc-moon.log', 'a');
      const proc = spawn(
        this.binaryPath,
        [
          DEFAULT_VNC_DISPLAY,
          '-localhost',
          'yes',
          '-rfbport',
          String(DEFAULT_VNC_PORT),
          '-SecurityTypes',
          'None',
          '-UseBlacklist=0',
          '-BlacklistThreshold=0',
          '-BlacklistTimeout=0',
          '-geometry',
          '1280x720',
          '-depth',
          '24',
          '-AlwaysShared',
          '-AcceptSetDesktopSize=1',
          '-desktop',
          'Moon Studio Debian 12 Cloud Desktop',
        ],
        {
          detached: true,
          stdio: ['ignore', logOut, logOut],
        }
      );
      proc.unref();
      this.xServerProc = proc;

      proc.once('exit', (code) => {
        if (this.xServerProc === proc) {
          this.xServerProc = null;
        }
        serverLogger.warn('noVNC', `Xtigervnc ${DEFAULT_VNC_DISPLAY} exited with code ${code}`);
      });

      let portReady = false;
      for (let i = 0; i < 20; i++) {
        await new Promise((r) => setTimeout(r, 150));
        if (await this.isPortOpen(DEFAULT_VNC_PORT, '127.0.0.1', 300)) {
          portReady = true;
          break;
        }
      }

      if (!portReady) {
        return {
          available: true,
          running: false,
          host: '127.0.0.1',
          port: DEFAULT_VNC_PORT,
          display: DEFAULT_VNC_DISPLAY,
          desktop: 'XFCE4 (Xtigervnc)',
          binary: this.binaryPath,
          error: 'Xtigervnc failed to bind 127.0.0.1:5901 in time.',
        };
      }

      if (fs.existsSync('/usr/bin/xsetroot')) {
        try {
          spawnSync('/usr/bin/xsetroot', ['-solid', '#0f172a'], {
            env: { ...process.env, DISPLAY: DEFAULT_VNC_DISPLAY },
            timeout: 1000,
          });
        } catch {
          // ignore
        }
      }

      serverLogger.info('noVNC', `Real TigerVNC desktop active on 127.0.0.1:${DEFAULT_VNC_PORT} (${DEFAULT_VNC_DISPLAY})`);
      this.ensureXfceSessionRunning();
      await new Promise((r) => setTimeout(r, 900));

      return {
        available: true,
        running: true,
        host: '127.0.0.1',
        port: DEFAULT_VNC_PORT,
        display: DEFAULT_VNC_DISPLAY,
        desktop: 'XFCE4 (Xtigervnc)',
        binary: this.binaryPath,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      serverLogger.warn('noVNC', `Failed to start Xtigervnc: ${msg}`);
      return {
        available: true,
        running: false,
        host: '127.0.0.1',
        port: DEFAULT_VNC_PORT,
        display: DEFAULT_VNC_DISPLAY,
        desktop: 'XFCE4 (Xtigervnc)',
        binary: this.binaryPath,
        error: msg,
      };
    }
  }

  private ensureXfceSessionRunning(): void {
    this.configureXfceDesktopEnvironment();
    if (this.isXfceAlreadyRunning()) {
      return;
    }

    const startwm = fs.existsSync('/usr/bin/startxfce4') ? '/usr/bin/startxfce4' : null;
    if (!startwm) return;

    this.ensureXfwmNoCompositor();

    try {
      const wmLog = fs.openSync('/tmp/xfce-vnc-session.log', 'a');
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        DISPLAY: DEFAULT_VNC_DISPLAY,
        HOME: process.env.HOME || '/root',
        USER: process.env.USER || 'root',
        XDG_SESSION_TYPE: 'x11',
        XDG_CURRENT_DESKTOP: 'XFCE',
        DESKTOP_SESSION: 'xfce',
      };
      delete env.DBUS_SESSION_BUS_ADDRESS;

      const launcher = fs.existsSync('/usr/bin/dbus-launch')
        ? spawn('/usr/bin/dbus-launch', ['--exit-with-session', startwm], {
            env,
            detached: true,
            stdio: ['ignore', wmLog, wmLog],
          })
        : spawn(startwm, [], {
            env,
            detached: true,
            stdio: ['ignore', wmLog, wmLog],
          });

      launcher.unref();
      this.wmProc = launcher;
      launcher.once('exit', () => {
        if (this.wmProc === launcher) {
          this.wmProc = null;
        }
      });
      serverLogger.info('noVNC', `Started XFCE4 desktop session on DISPLAY=${DEFAULT_VNC_DISPLAY}`);
    } catch (err) {
      serverLogger.warn('noVNC', `XFCE4 launch notice: ${err}`);
    }
  }

  public getStatusSync(): VncDesktopStatus {
    return {
      available: Boolean(this.binaryPath),
      running: Boolean(this.xServerProc && !this.xServerProc.killed),
      host: '127.0.0.1',
      port: DEFAULT_VNC_PORT,
      display: DEFAULT_VNC_DISPLAY,
      desktop: 'XFCE4 (Xtigervnc)',
      binary: this.binaryPath,
    };
  }
}

export const vncDesktopService = new VncDesktopService();
