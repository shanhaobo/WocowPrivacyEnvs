import { execFile } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { app } from 'electron'

const execute = promisify(execFile)
const scripts = {
  audit: ['audit-offline.ps1', ''],
  snapshot: ['snapshot.ps1', 'capture', 'restore'],
  privacy: ['apply-privacy.ps1', 'applyPreset', 'fixItem'],
  firewall: ['firewall-shield.ps1', 'status', 'enable', 'disable', 'listProcesses', 'scanExecutables', 'enableForceProxy', 'disableForceProxy'],
  session: ['session.ps1', 'isAdmin', 'elevate'],
} as const

export function resourcePath(...segments: string[]): string {
  return join(app.isPackaged ? process.resourcesPath : app.getAppPath(), ...segments)
}

// Each script writes exactly one compact JSON line. Never take a warning as data.
export function parseOutput(output: string): unknown {
  const results: unknown[] = []
  for (const line of output.split(/\r?\n/)) {
    const value = line.trim().replace(/^WOCOW_JSON:\s*/, '')
    if (!/^(?:\{|\[|true$|false$)/.test(value)) continue
    try { results.push(JSON.parse(value)) } catch { /* non-JSON diagnostics */ }
  }
  if (results.length !== 1) throw new Error('PowerShell 返回的数据无效')
  return results[0]
}

export async function runPS<K extends keyof typeof scripts>(
  script: K, action: (typeof scripts)[K][number], payload: unknown = {},
): Promise<unknown> {
  const [file, ...actions] = scripts[script]
  if (!(actions as readonly string[]).includes(action)) throw new Error('未知操作')
  const dir = await mkdtemp(join(tmpdir(), 'wocow-'))
  try {
    const path = join(dir, 'payload.json')
    await writeFile(path, JSON.stringify(payload), { encoding: 'utf8', flag: 'wx', mode: 0o600 })
    const args = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
      '-File', resourcePath('scripts', 'ps', file)]
    if (action) args.push('-Action', action)
    args.push('-PayloadPath', path)
    // A shortcut or launcher can supply a working directory PowerShell cannot read.
    const system32 = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32')
    const exe = join(system32, 'WindowsPowerShell', 'v1.0', 'powershell.exe')
    const { stdout } = await execute(exe, args, {
      cwd: system32, windowsHide: true, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024,
      timeout: script === 'firewall' ? 45_000 : 120_000,
    }).catch((error: { killed?: boolean, stderr?: string }) => {
      const message = error.killed ? '操作超时' : error.stderr?.trim().split(/\r?\n/)[0]?.slice(0, 300)
      throw new Error(`PowerShell ${action || script} 失败 ${message || ''}`)
    })
    return parseOutput(stdout)
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 3 })
  }
}

export async function checkIsAdmin(): Promise<boolean> {
  return (await runPS('session', 'isAdmin')) === true
}

export async function relaunchElevated(): Promise<void> {
  app.releaseSingleInstanceLock()
  try {
    const ok = await runPS('session', 'elevate', {
      exe: (app.isPackaged && process.env.PORTABLE_EXECUTABLE_FILE) || process.execPath,
      cwd: process.cwd(),
      project: app.isPackaged ? undefined : app.getAppPath(),
    })
    if (ok !== true) throw new Error('提权失败')
  } catch (error) {
    if (!app.requestSingleInstanceLock()) app.quit()
    throw error
  }
  app.quit()
}
