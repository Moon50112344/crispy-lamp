import fs from 'node:fs';
import net from 'node:net';
import { Router, Request, Response } from 'express';
import { vmManager } from './vmManager';
import { hypervisor } from './hypervisor';
import { serverLogger, LogLevel, LogEntry } from './logger';
import { probeHostInfrastructure } from './infrastructure';
import { rdpSessionMonitor } from './rdpSessionMonitor';
import { imageManager, SupportedOsId, isSupportedOsId } from './imageManager';
import { vmMetricsCollector } from './metrics';
import multer from 'multer';
import { fileTransferService } from './fileTransfer';
import { appStoreService } from './appStoreService';
import { registryStore } from './registryStore';
import { createManagementRouter } from './managementApi';
import { sanitizePublicRecord } from './credentialPolicy';
import { extractClientIp, checkIpMachineQuota } from './ipQuota';
import { vncDesktopService } from './vncService';

const upload = multer({
  dest: '/tmp/uploads/',
  limits: { fileSize: 500 * 1024 * 1024 }, // 500MB limit
});

export const apiRouter = Router();

// Mount Machine, VPS, Discord User & Health REST API
apiRouter.use(
  createManagementRouter({
    store: registryStore,
    vmAdapter: vmManager,
  })
);

/**
 * Main User Connection Endpoint (Section VIII & VI)
 * Website calls this to obtain the required fields: IP:Port, Username, Password, OS Info
 */
apiRouter.get('/connection', async (req: Request, res: Response) => {
  const info = vmManager.getPublicConnectionInfo();
  if (!info) {
    return res.status(503).json({
      success: false,
      error: 'Chưa có máy ảo nào hoạt động trên hệ thống.',
    });
  }

  const clientIp = extractClientIp(req);
  const ipQuota = checkIpMachineQuota(vmManager.getAllVms(), clientIp, 1);

  return res.json({
    success: true,
    ipAddress: info.ipAddress,
    realEgressIp: info.realEgressIp,
    ingressHost: info.ingressHost,
    port: info.port,
    publicEndpoint: info.publicEndpoint,
    connectionAddress: info.connectionAddress,
    novncUrl: `/novnc.html?vmId=${encodeURIComponent(info.vmId)}`,
    ipQuota,
    username: info.username,
    password: info.password,
    status: info.status,
    lifecycleState: info.lifecycleState,
    lifecycleLabel: info.lifecycleLabel,
    vmId: info.vmId,
    osId: info.osId,
    osName: info.osName,
    isVerified: info.isVerified,
    directTcpBlocked: info.directTcpBlocked,
    ipProvider: info.ipProvider,
    isBackupProvider: info.isBackupProvider,
    refusedProviders: info.refusedProviders,
    installCompleted: info.installCompleted,
    bootMode: info.bootMode,
    hardwareProfile: info.hardwareProfile,
    oomDetected: info.oomDetected,
    remediation: info.remediation,
    securityWarning: info.securityWarning,
    failureReason: info.failureReason,
    statusMessage: info.statusMessage,
    networkNotice: info.networkNotice,
  });
});

/**
 * Per-IP single-machine quota check (1 active VM per client IP until deleted)
 */
apiRouter.get('/ip-quota', (req: Request, res: Response) => {
  const clientIp = extractClientIp(req);
  const quota = checkIpMachineQuota(vmManager.getAllVms(), clientIp, 1);
  return res.json({ success: true, ...quota });
});

/**
 * Real-time VM vCPU & Memory Metrics Endpoint
 * Used by Recharts component to render live utilization charts
 */
apiRouter.get('/vm/metrics', (req: Request, res: Response) => {
  const vmId = req.query.vmId as string | undefined;
  const metrics = vmMetricsCollector.getMetrics(vmId);
  return res.json(metrics);
});

/**
 * Operating System Catalog Endpoint (Section IV)
 * Returns supported OS definitions: Debian 12, Windows 10, and Windows 7
 */
apiRouter.get('/os-list', (_req: Request, res: Response) => {
  const catalog = imageManager.getOsCatalog();
  return res.json({ success: true, osList: catalog });
});

/**
 * ISO & Image Status Endpoint (Section VI)
 */
apiRouter.get('/images', (_req: Request, res: Response) => {
  const images = imageManager.getAllImageStatuses();
  return res.json({ success: true, autoDownloader: 'dockurr/windows', images });
});

apiRouter.post('/images/:osId/download', (req: Request, res: Response) => {
  const { osId } = req.params;
  if (!isSupportedOsId(osId)) {
    return res.status(400).json({ success: false, error: `Invalid osId '${osId}'` });
  }
  if (osId === 'debian-12') {
    return res.status(400).json({ success: false, error: 'Debian 12 runs natively on container host and does not require ISO download.' });
  }
  const result = imageManager.startBackgroundDownload(osId);
  if (result.error) {
    return res.status(422).json({
      success: false,
      error: result.error,
      image: result.status,
    });
  }
  return res.status(result.started ? 202 : 200).json({
    success: true,
    started: result.started,
    alreadyRunning: result.alreadyRunning,
    image: result.status,
  });
});

apiRouter.post('/images/:osId/abort', (req: Request, res: Response) => {
  const { osId } = req.params;
  if (!isSupportedOsId(osId)) {
    return res.status(400).json({ success: false, error: `Invalid osId '${osId}'` });
  }
  const aborted = imageManager.abortActiveDownload(osId);
  return res.json({
    success: true,
    aborted,
    image: imageManager.getImageStatus(osId),
  });
});

apiRouter.post('/images/:osId/verify', async (req: Request, res: Response) => {
  const { osId } = req.params;
  if (!isSupportedOsId(osId)) {
    return res.status(400).json({ success: false, error: `Invalid osId '${osId}'` });
  }
  const status = await imageManager.verifyLocalIso(osId);
  return res.json({
    success: status.checksumStatus !== 'MISMATCH',
    image: status,
  });
});

apiRouter.delete('/images/:osId', (req: Request, res: Response) => {
  const { osId } = req.params;
  if (!isSupportedOsId(osId)) {
    return res.status(400).json({ success: false, error: `Invalid osId '${osId}'` });
  }
  if (osId === 'debian-12') {
    return res.status(400).json({ success: false, error: 'Cannot delete Debian 12 native host marker.' });
  }
  const activeUsingIso = vmManager.getAllVms().some(
    (vm) =>
      vm.osId === osId &&
      !vm.installCompleted &&
      (vm.status === 'Queued' ||
        vm.status === 'Preparing' ||
        vm.status === 'Downloading Image' ||
        vm.status === 'Creating Disk' ||
        vm.status === 'Installing' ||
        vm.status === 'Booting')
  );
  if (activeUsingIso) {
    return res.status(409).json({
      success: false,
      error: `Không thể xóa ISO ${osId} vì đang có máy ảo sử dụng để cài đặt.`,
    });
  }
  const removed = imageManager.deleteCachedIso(osId);
  return res.json({
    success: true,
    removed,
    image: imageManager.getImageStatus(osId),
  });
});

/**
 * Infrastructure Audit Endpoint (Section III)
 */
apiRouter.get('/infra', (_req: Request, res: Response) => {
  const report = probeHostInfrastructure();
  return res.json({ success: true, report });
});

/**
 * Server Logs Endpoint - Query historical logs (Section V & Phần 2)
 */
apiRouter.get('/logs', (req: Request, res: Response) => {
  const limit = req.query.limit ? parseInt(req.query.limit as string, 10) : 200;
  const level = req.query.level as LogLevel | undefined;
  const component = req.query.component as string | undefined;
  const vmId = req.query.vmId as string | undefined;

  const logs = serverLogger.getLogs({ limit, level, component, vmId });
  return res.json({ success: true, logs });
});

/**
 * Real-time Server Logs SSE Streaming Endpoint (Phần 2.3)
 */
apiRouter.get('/logs/stream', (req: Request, res: Response) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();

  const initialLogs = serverLogger.getLogs({ limit: 50 });
  res.write(`event: init\ndata: ${JSON.stringify(initialLogs)}\n\n`);

  const onLog = (entry: LogEntry) => {
    res.write(`data: ${JSON.stringify(entry)}\n\n`);
  };

  serverLogger.on('log', onLog);

  const pingInterval = setInterval(() => {
    res.write(': ping\n\n');
  }, 15000);

  req.on('close', () => {
    clearInterval(pingInterval);
    serverLogger.off('log', onLog);
  });
});

/**
 * Real Host Diagnostics - checks ports and real system state
 */
apiRouter.post('/logs/diagnostic', async (_req: Request, res: Response) => {
  const result = await rdpSessionMonitor.runRealHostDiagnostic();
  return res.json({ success: true, result });
});

/**
 * Real Cloud Web Terminal / Interactive Shell Execution (100% Real, zero fake)
 */
apiRouter.post('/terminal/exec', async (req: Request, res: Response) => {
  const cmd = (req.body?.command || '').trim();
  if (!cmd) {
    return res.status(400).json({ success: false, error: 'Câu lệnh không được để trống.' });
  }

  // Prevent destructive commands on container root filesystem
  if (/rm\s+-rf\s+\/($|\s)/.test(cmd)) {
    return res.status(403).json({ success: false, error: 'Lệnh xóa hệ thống bị chặn để bảo vệ máy chủ.' });
  }

  const { exec } = await import('node:child_process');
  const startTime = Date.now();
  exec(cmd, { timeout: 8000, maxBuffer: 1024 * 512 }, (err, stdout, stderr) => {
    const durationMs = Date.now() - startTime;
    serverLogger.info('WebTerminal', `Executed: "${cmd.substring(0, 50)}" (${durationMs}ms, exit: ${err ? err.code || 1 : 0})`);
    return res.json({
      success: !err || err.code === 0,
      stdout: stdout || '',
      stderr: stderr || (err ? err.message : ''),
      exitCode: err ? (err.code || 1) : 0,
      durationMs,
    });
  });
});

/**
 * Real Live System Metrics
 */
apiRouter.get('/system-info', async (_req: Request, res: Response) => {
  const os = await import('node:os');
  const cpus = os.cpus();
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const usedMem = totalMem - freeMem;

  return res.json({
    success: true,
    system: {
      hostname: os.hostname(),
      platform: os.platform(),
      release: os.release(),
      uptime: os.uptime(),
      cpuModel: cpus[0]?.model || 'Cloud vCPU',
      cores: cpus.length,
      totalRamMb: Math.round(totalMem / 1024 / 1024),
      freeRamMb: Math.round(freeMem / 1024 / 1024),
      usedRamPercent: Math.round((usedMem / totalMem) * 100),
      loadAvg: os.loadavg(),
    },
  });
});

/**
 * Genuine RDP Connection Profile (.rdp file)
 */
apiRouter.get('/rdp-download', (_req: Request, res: Response) => {
  const info = vmManager.getPublicConnectionInfo();
  if (!info) {
    return res.status(404).send('VM not available');
  }

  const rdpContent = [
    `full address:s:${info.ipAddress}:${info.port || 3389}`,
    `username:s:${info.username}`,
    `prompt for credentials:i:1`,
    `administrative session:i:1`,
    `screen mode id:i:2`,
    `use multimon:i:0`,
    `desktopwidth:i:1440`,
    `desktopheight:i:900`,
    `session bpp:i:32`,
    `compression:i:1`,
    `keyboardhook:i:2`,
    `audiomode:i:0`,
    `redirectprinters:i:0`,
    `redirectcomports:i:0`,
    `redirectsmartcards:i:0`,
    `redirectclipboard:i:1`,
    `redirectposdevices:i:0`,
    `drivestoredirect:s:`,
    `autoreconnection enabled:i:1`,
    `authentication level:i:2`,
    `negotiate security layer:i:1`,
  ].join('\r\n');

  res.setHeader('Content-Type', 'application/x-rdp');
  res.setHeader('Content-Disposition', `attachment; filename="MoonStudio-${info.vmId}.rdp"`);
  return res.send(rdpContent);
});

/**
 * VM Management Endpoints (Section IV & V)
 */
apiRouter.get('/vms', (_req: Request, res: Response) => {
  const vms = vmManager.getAllVms().map((vm) =>
    vm.isPolicyManaged || vm.isApiManaged ? sanitizePublicRecord(vm as unknown as Record<string, unknown>) : vm
  );
  return res.json({ success: true, vms });
});

apiRouter.post('/vms', async (req: Request, res: Response) => {
  const { osId, name, cores, memoryMb, diskGb } = req.body || {};

  // Strict validation of allowed OS IDs
  if (!isSupportedOsId(osId)) {
    return res.status(400).json({
      success: false,
      error: `Hệ điều hành không hợp lệ: '${osId}'. Hệ thống chỉ hỗ trợ 'debian-12', 'windows-10', hoặc 'windows-7'.`,
    });
  }

  const parsedCores = cores !== undefined ? Number(cores) : undefined;
  const parsedMemoryMb = memoryMb !== undefined ? Number(memoryMb) : undefined;
  const parsedDiskGb = diskGb !== undefined ? Number(diskGb) : undefined;
  if (
    (parsedCores !== undefined && (!Number.isFinite(parsedCores) || parsedCores < 1 || parsedCores > 8)) ||
    (parsedMemoryMb !== undefined && (!Number.isFinite(parsedMemoryMb) || parsedMemoryMb < 512 || parsedMemoryMb > 16384)) ||
    (parsedDiskGb !== undefined && (!Number.isFinite(parsedDiskGb) || parsedDiskGb < 10 || parsedDiskGb > 200))
  ) {
    return res.status(400).json({
      success: false,
      code: 'INVALID_SPECS',
      error: 'Thông số phần cứng không hợp lệ (Cores: 1-8, RAM: 512-16384 MB, Disk: 10-200 GB).',
    });
  }

  const clientIp = extractClientIp(req);
  const quota = checkIpMachineQuota(vmManager.getAllVms(), clientIp, 1);
  if (!quota.allowed) {
    return res.status(409).json({
      success: false,
      code: 'IP_MACHINE_LIMIT_REACHED',
      clientIp: quota.clientIp,
      activeCount: quota.activeCount,
      maxMachines: quota.maxMachines,
      existingVm: quota.existingVm,
      error: quota.error,
    });
  }

  const safeName = typeof name === 'string' && name.trim() ? name.trim().slice(0, 80) : undefined;
  const preflight = vmManager.checkProvisioningPreflight(osId, parsedMemoryMb);
  if (!preflight.ready) {
    return res.status(422).json({
      success: false,
      code: preflight.code || 'PREFLIGHT_FAILED',
      error: preflight.error,
      remediation: preflight.remediation,
      kvmAvailable: preflight.kvmAvailable,
    });
  }

  try {
    const vm = await vmManager.createVm({
      osId: osId as SupportedOsId,
      name: safeName,
      cores: parsedCores,
      memoryMb: parsedMemoryMb,
      diskGb: parsedDiskGb,
      ownerIp: quota.clientIp,
    });
    // Auto select newly created VM
    vmManager.setPrimaryVm(vm.id);
    return res.status(201).json({ success: true, vm, clientIp: quota.clientIp });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return res.status(500).json({ success: false, error: msg });
  }
});

apiRouter.get('/vms/:id', (req: Request, res: Response) => {
  const vm = vmManager.getVm(req.params.id);
  if (!vm) return res.status(404).json({ success: false, error: 'VM not found' });
  const safeVm =
    vm.isPolicyManaged || vm.isApiManaged
      ? sanitizePublicRecord(vm as unknown as Record<string, unknown>)
      : vm;
  return res.json({ success: true, vm: safeVm });
});

apiRouter.post('/vms/:id/select', (req: Request, res: Response) => {
  const ok = vmManager.setPrimaryVm(req.params.id);
  if (!ok) return res.status(404).json({ success: false, error: 'VM not found' });
  return res.json({ success: true });
});

apiRouter.post('/vms/:id/start', async (req: Request, res: Response) => {
  if (!vmManager.getVm(req.params.id)) return res.status(404).json({ success: false, error: 'VM not found' });
  const ok = await vmManager.startVm(req.params.id);
  return res.json({ success: ok });
});

apiRouter.post('/vms/:id/shutdown', async (req: Request, res: Response) => {
  if (!vmManager.getVm(req.params.id)) return res.status(404).json({ success: false, error: 'VM not found' });
  const ok = await vmManager.shutdownVm(req.params.id);
  return res.json({ success: ok });
});

apiRouter.post('/vms/:id/restart', async (req: Request, res: Response) => {
  if (!vmManager.getVm(req.params.id)) return res.status(404).json({ success: false, error: 'VM not found' });
  const ok = await vmManager.restartVm(req.params.id);
  return res.json({ success: ok });
});

apiRouter.post('/vms/:id/stop', async (req: Request, res: Response) => {
  if (!vmManager.getVm(req.params.id)) return res.status(404).json({ success: false, error: 'VM not found' });
  const ok = await vmManager.stopVm(req.params.id);
  return res.json({ success: ok });
});

apiRouter.post('/vms/:id/force-stop', async (req: Request, res: Response) => {
  if (!vmManager.getVm(req.params.id)) return res.status(404).json({ success: false, error: 'VM not found' });
  const ok = await vmManager.forceStopVm(req.params.id);
  return res.json({ success: ok });
});

apiRouter.post('/vms/:id/delete', async (req: Request, res: Response) => {
  if (!vmManager.getVm(req.params.id)) return res.status(404).json({ success: false, error: 'VM not found' });
  const ok = await vmManager.deleteVm(req.params.id);
  return res.json({ success: ok, deletedVmId: req.params.id });
});

apiRouter.delete('/vms/:id', async (req: Request, res: Response) => {
  if (!vmManager.getVm(req.params.id)) return res.status(404).json({ success: false, error: 'VM not found' });
  const ok = await vmManager.deleteVm(req.params.id);
  return res.json({ success: ok, deletedVmId: req.params.id });
});

/**
 * noVNC Console Transport Discovery Endpoint
 */
apiRouter.get('/vms/:id/novnc-info', async (req: Request, res: Response) => {
  const vm = vmManager.getVm(req.params.id);
  if (!vm) {
    return res.status(404).json({ success: false, error: 'VM not found' });
  }

  const proc = hypervisor.getVmProcess(vm.id);
  let resolvedVncPort: number | undefined = proc?.vncPort;
  let vncAvailable = false;
  let vncSource: 'qemu' | 'tigervnc-xfce4' | null = null;
  let desktopName: string | null = null;

  if (resolvedVncPort && Number.isInteger(resolvedVncPort)) {
    vncAvailable = await vncDesktopService.isPortOpen(resolvedVncPort, '127.0.0.1', 600);
    if (vncAvailable) {
      vncSource = 'qemu';
      desktopName = `${vm.osName} (QEMU VNC)`;
    }
  }

  if (!vncAvailable && vm.osId === 'debian-12' && vm.status !== 'Stopped' && vm.status !== 'Failed') {
    const vncStatus = await vncDesktopService.ensureDebianVncDesktop();
    if (vncStatus.running) {
      vncAvailable = true;
      resolvedVncPort = vncStatus.port;
      vncSource = 'tigervnc-xfce4';
      desktopName = vncStatus.desktop;
    }
  }

  const qmpSocket = proc?.qmpSocketPath || `/tmp/qmp-${vm.id}.sock`;
  const qmpAvailable = Boolean(proc?.pid && fs.existsSync(qmpSocket));
  const clientIp = extractClientIp(req);

  return res.json({
    success: true,
    vmId: vm.id,
    name: vm.name,
    osId: vm.osId,
    osName: vm.osName,
    status: vm.status,
    lifecycleState: vm.lifecycleState,
    vncAvailable,
    vncPort: resolvedVncPort || null,
    vncSource,
    desktopName,
    qmpAvailable,
    wsPath: `/ws/novnc?vmId=${encodeURIComponent(vm.id)}`,
    novncUrl: `/novnc.html?vmId=${encodeURIComponent(vm.id)}`,
    clientIp,
    ownerIp: vm.ownerIp || null,
  });
});

apiRouter.post('/vms/:id/rebuild', async (req: Request, res: Response) => {
  if (!vmManager.getVm(req.params.id)) return res.status(404).json({ success: false, error: 'VM not found' });
  const vm = await vmManager.rebuildVm(req.params.id);
  return res.json({ success: !!vm, vm });
});

/**
 * Reload IP / Endpoint Rotation Endpoint (Section VI & User Request)
 * Rotates public IP/port via tunnel reload and updates VM state
 */
apiRouter.post('/reload-ip', async (req: Request, res: Response) => {
  const vmId = (req.body?.vmId as string) || undefined;
  const preferBackup = Boolean(req.body?.preferBackup);
  try {
    const result = await vmManager.reloadIp(vmId, { preferBackup });
    return res.json({
      success: true,
      mode: result.mode,
      provider: result.provider,
      backupUsed: result.backupUsed,
      refusedProviders: result.refusedProviders,
      relayAvailable: result.relayAvailable,
      relayNotice: result.relayNotice,
      vm: result.vm,
      oldEndpoint: result.oldEndpoint,
      newEndpoint: result.newEndpoint,
      connectionAddress: result.newEndpoint,
      ipAddress: result.vm.ipAddress,
      port: result.port,
      message: result.relayAvailable
        ? `Đã cấp phát địa chỉ IP & Cổng mới thành công: ${result.newEndpoint}`
        : result.relayNotice || `Đã cập nhật IP Egress thật: ${result.newEndpoint}`,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    serverLogger.error('API', `Reload IP failed: ${msg}`);
    return res.status(500).json({ success: false, error: msg });
  }
});

apiRouter.post('/vms/:id/reload-ip', async (req: Request, res: Response) => {
  const preferBackup = Boolean(req.body?.preferBackup);
  try {
    const result = await vmManager.reloadIp(req.params.id, { preferBackup });
    return res.json({
      success: true,
      mode: result.mode,
      provider: result.provider,
      backupUsed: result.backupUsed,
      refusedProviders: result.refusedProviders,
      relayAvailable: result.relayAvailable,
      relayNotice: result.relayNotice,
      vm: result.vm,
      oldEndpoint: result.oldEndpoint,
      newEndpoint: result.newEndpoint,
      connectionAddress: result.newEndpoint,
      ipAddress: result.vm.ipAddress,
      port: result.port,
      message: result.relayAvailable
        ? `Đã cấp phát địa chỉ IP & Cổng mới cho ${result.vm.name}: ${result.newEndpoint}`
        : result.relayNotice || `Đã cập nhật IP Egress thật cho ${result.vm.name}: ${result.newEndpoint}`,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    serverLogger.error('API', `Reload IP for ${req.params.id} failed: ${msg}`);
    return res.status(500).json({ success: false, error: msg });
  }
});

/**
 * Real VM Framebuffer Screenshot Endpoint (QMP Screendump -> Fast In-Memory PNG)
 */
apiRouter.get('/vms/:id/screenshot', async (req: Request, res: Response) => {
  const { id } = req.params;
  if (!vmManager.getVm(id)) {
    return res.status(404).json({ success: false, error: 'VM not found' });
  }
  const shot = await hypervisor.takeScreenshotBuffer(id);
  if (!shot) {
    return res.status(404).json({ success: false, error: 'Framebuffer not available or VM not running' });
  }
  res.setHeader('Content-Type', shot.mimeType);
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  if (shot.width > 0 && shot.height > 0) {
    res.setHeader('X-Framebuffer-Width', String(shot.width));
    res.setHeader('X-Framebuffer-Height', String(shot.height));
  }
  return res.send(shot.buffer);
});

/**
 * Real QMP VM Status Endpoint
 */
apiRouter.get('/vms/:id/qmp-status', async (req: Request, res: Response) => {
  const { id } = req.params;
  if (!vmManager.getVm(id)) {
    return res.status(404).json({ success: false, error: 'VM not found' });
  }
  const status = await hypervisor.queryStatus(id);
  return res.json({ success: !!status, status });
});

/**
 * Full Interactive Mouse, Keyboard Combo, Text & Legacy Key Injection via QMP
 */
apiRouter.post('/vms/:id/input', async (req: Request, res: Response) => {
  const { id } = req.params;
  if (!vmManager.getVm(id)) {
    return res.status(404).json({ success: false, error: 'VM not found' });
  }
  const body = req.body || {};
  const inputType = typeof body.type === 'string' ? body.type : undefined;

  if (inputType === 'mouse_move') {
    const normX = Number(body.normX);
    const normY = Number(body.normY);
    if (!Number.isFinite(normX) || !Number.isFinite(normY)) {
      return res.status(400).json({ success: false, error: 'Invalid normX/normY coordinates' });
    }
    const ok = await hypervisor.sendMouseInput(id, { action: 'move', normX, normY });
    return res.json({ success: ok });
  }

  if (inputType === 'mouse_click') {
    const normX = Number(body.normX);
    const normY = Number(body.normY);
    if (!Number.isFinite(normX) || !Number.isFinite(normY)) {
      return res.status(400).json({ success: false, error: 'Invalid normX/normY coordinates' });
    }
    const button = body.button === 'right' || body.button === 'middle' ? body.button : 'left';
    const doubleClick = Boolean(body.doubleClick);
    const ok = await hypervisor.sendMouseInput(id, {
      action: 'click',
      normX,
      normY,
      button,
      doubleClick,
    });
    return res.json({ success: ok });
  }

  if (inputType === 'mouse_down' || inputType === 'mouse_up') {
    const normX = typeof body.normX === 'number' ? body.normX : undefined;
    const normY = typeof body.normY === 'number' ? body.normY : undefined;
    const button = body.button === 'right' || body.button === 'middle' ? body.button : 'left';
    const ok = await hypervisor.sendMouseInput(id, {
      action: inputType === 'mouse_down' ? 'down' : 'up',
      normX,
      normY,
      button,
    });
    return res.json({ success: ok });
  }

  if (inputType === 'mouse_wheel') {
    const normX = typeof body.normX === 'number' ? body.normX : undefined;
    const normY = typeof body.normY === 'number' ? body.normY : undefined;
    const direction = body.direction === 'up' ? 'up' : 'down';
    const ok = await hypervisor.sendMouseInput(id, {
      action: 'wheel',
      normX,
      normY,
      direction,
    });
    return res.json({ success: ok });
  }

  if (inputType === 'key_combo') {
    if (!Array.isArray(body.keys) || body.keys.length === 0) {
      return res.status(400).json({ success: false, error: 'Missing keys array for key_combo' });
    }
    const ok = await hypervisor.sendKeyCombo(
      id,
      body.keys.map((k: unknown) => String(k))
    );
    return res.json({ success: ok });
  }

  if (inputType === 'text') {
    if (typeof body.text !== 'string' || body.text.length === 0) {
      return res.status(400).json({ success: false, error: 'Missing text parameter' });
    }
    const ok = await hypervisor.sendTextInput(id, body.text);
    return res.json({ success: ok });
  }

  const { key } = body;
  if (!key) {
    return res.status(400).json({ success: false, error: 'Missing key parameter' });
  }
  const ok = await hypervisor.sendInputKey(id, String(key));
  return res.json({ success: ok });
});

/**
 * File Upload Endpoint:
 * Mode 1: 'folder' -> Saves directly to user's directory (Desktop, Downloads, etc.)
 * Mode 2: 'install' -> Automatically executes/installs .exe (via Wine), .deb, or script
 */
apiRouter.post('/files/upload', upload.single('file'), async (req: Request, res: Response) => {
  try {
    if (!req.file) {
      return res.status(400).json({ success: false, error: 'Vui lòng chọn một tệp để tải lên.' });
    }

    const mode = (req.body.mode === 'install' ? 'install' : 'folder') as 'folder' | 'install';
    const targetDir = req.body.targetDir as string | undefined;

    const result = await fileTransferService.handleUploadedFile({
      tempFilePath: req.file.path,
      originalFileName: req.file.originalname,
      targetDir,
      mode,
    });

    return res.json({
      success: true,
      file: result,
      message: mode === 'install'
        ? `Đã tải lên và kích hoạt tự động cài đặt / chạy tệp ${result.fileName}!`
        : `Đã lưu tệp ${result.fileName} vào thư mục ${result.targetDir}!`,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    serverLogger.error('FileTransfer', `Upload failed: ${msg}`);
    return res.status(500).json({ success: false, error: msg });
  }
});

/**
 * Directory Files Listing Endpoint
 */
apiRouter.get('/files/list', (req: Request, res: Response) => {
  try {
    const dir = req.query.dir as string | undefined;
    const result = fileTransferService.listFiles(dir);
    return res.json({ success: true, ...result });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return res.status(500).json({ success: false, error: msg });
  }
});

/**
 * File Execution Endpoint (.exe with Wine, .deb with apt, .sh with bash)
 */
apiRouter.post('/files/execute', async (req: Request, res: Response) => {
  try {
    const { filePath } = req.body;
    if (!filePath) {
      return res.status(400).json({ success: false, error: 'Thiếu đường dẫn tệp tin (filePath).' });
    }
    const result = await fileTransferService.executeFile(String(filePath));
    return res.json({ ...result });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return res.status(500).json({ success: false, error: msg });
  }
});

/**
 * File Deletion Endpoint
 */
apiRouter.delete('/files', (req: Request, res: Response) => {
  try {
    const filePath = req.query.path as string;
    if (!filePath) {
      return res.status(400).json({ success: false, error: 'Thiếu đường dẫn tệp tin (path).' });
    }
    const ok = fileTransferService.deleteFile(filePath);
    return res.json({ success: ok, message: 'Đã xóa tệp tin thành công.' });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return res.status(500).json({ success: false, error: msg });
  }
});

/**
 * App & Game Store Catalog Endpoint
 */
apiRouter.get('/apps', (_req: Request, res: Response) => {
  try {
    const catalog = appStoreService.getCatalog();
    return res.json({ success: true, catalog });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return res.status(500).json({ success: false, error: msg });
  }
});

/**
 * App Installation Endpoint (explicit user trigger required)
 */
apiRouter.post('/apps/:appId/install', async (req: Request, res: Response) => {
  try {
    const { appId } = req.params;
    const result = await appStoreService.installApp(appId);
    return res.json({ ...result });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return res.status(500).json({ success: false, error: msg });
  }
});

/**
 * App Launch Endpoint
 */
apiRouter.post('/apps/:appId/launch', (req: Request, res: Response) => {
  try {
    const { appId } = req.params;
    const result = appStoreService.launchApp(appId);
    return res.json({ ...result });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return res.status(500).json({ success: false, error: msg });
  }
});

/**
 * App Uninstall Endpoint
 */
apiRouter.post('/apps/:appId/uninstall', (req: Request, res: Response) => {
  try {
    const { appId } = req.params;
    const result = appStoreService.uninstallApp(appId);
    return res.json({ ...result });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return res.status(500).json({ success: false, error: msg });
  }
});


