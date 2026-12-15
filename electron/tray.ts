import { app, dialog, Menu, nativeImage, Tray, type MenuItemConstructorOptions } from 'electron'
import type { PrivacyEngine } from './services/privacyEngine'
import type { OperationResult, WirelessMode } from '../src/shared/types'

// Supersampled 32px RGBA shield. Keep both native resolutions for Windows scaling.
const shield = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAACyklEQVR4nL3OT0sVURgG8HdREFwXwd00D3fhMlq1dOGiZYu+QHXHsgz8CC5aXPBThMSlxKsgCKIglnFDiQJBDKEQhIEgDvQgChcEMXhrxnNqnHtmvP9q8WOGc973eY6AP6UPI1bPGQKedqsCnk6Bp1/BU7W+2rNKt3kCnnTiGnhSBU/egida4MzOVO3OpdkCtorcAVszYKsFtrRLLbs7WtQh4HHW8O9vDTyOwGMdkMhmDmf7BDx0JsDDLfBQ/7Gm7Up6Bfzh6H+W9AponAg0+p9ErlfA704EftdBKDcaOjQ+qYH5ljcTuV4BvzkfwXihP+XGnF6t3NKrwU0thc80MJFv7qPrFTBymmA83LtyY/ZPuVMKJzQwB9nZpusV8MBZAePB3pQbr9rKzx/wVAOzn51fcb0C7jt1MB5sV27UE0X3/vInGpgvvp266xXwi1MH4+GLyo2X5+GVW8l/7n1b+bgGZq9t3qq7XgH3nBoYL/xVbsxcDE8eMZN//6f8sQbms2bzUmquV8BdpwbuatrQ+JO28PNHvEj4yx9pYHY0m5VRc70C7jiTYLz4V2C2tRSOeR/hLx9LdrI5HpOuV8BtZxSMly8KzCcthWH7I9rKw2TWl+Ex6noF/JQWgXHIRYH5oKWwWlBeTWZ8ux5RulPAD2nTYBzULjCbWgofesofJnd5ex7T6U4BN9Nug3GYX2Deayl8kCp/kJwV7XjcTncK2MyaB5uaJzDvtBTeT8T/RbMes9k+ATeyroMbEbiheQLzJlE04xFnDmX7BFz3GQXXz8B1HZA4a8TXJeBanmlwTQfkeV6PgKt5roCrdXBV+1S3Wd4eAZcvMwUun4HL2qUzu1uYL+BSJ+6BSy1wSTvUsjuXZgu42Kmb4OIWuKiX2LKzHeUKuNCtCXDhCFzQjCN711WegHO9uAHOzYNzas3bs66zBHzdj7tWzxm/APtdNmqL1ZIsAAAAAElFTkSuQmCC'

export class AppTray {
  private readonly tray: Tray
  private busy = false
  private admin = false
  private revision = 0

  constructor(private readonly engine: PrivacyEngine, private readonly show: () => void) {
    const image = nativeImage.createFromDataURL(shield)
    if (image.isEmpty()) throw new Error('无法解码托盘 PNG 图标')
    const icon = image.resize({ width: 16, height: 16 })
    icon.addRepresentation({ scaleFactor: 2, buffer: image.toPNG() })
    const scales = icon.getScaleFactors()
    if (icon.isEmpty() || !scales.includes(1) || !scales.includes(2)) throw new Error('无法创建托盘图标')
    this.tray = new Tray(icon)
    this.tray.setToolTip('WocowPrivacyEnvs')
    this.tray.on('click', show)
    this.tray.on('double-click', show)
    void this.updateMenu()
    void engine.isAdmin().then(admin => {
      this.admin = admin
      return this.updateMenu()
    }).catch(console.error)
  }

  private async run(work: () => Promise<OperationResult | void>) {
    if (this.busy) return
    this.busy = true
    void this.updateMenu()
    try {
      const result = await work()
      if (result && (!result.success || result.requiresReboot)) {
        await dialog.showMessageBox({ type: 'warning', message: result.message,
          detail: result.requiresReboot ? '需重启 Windows 生效' : '请查看操作审计日志' })
      }
    } catch (error) {
      dialog.showErrorBox('WocowPrivacyEnvs', error instanceof Error ? error.message : String(error))
    } finally {
      this.busy = false
      void this.updateMenu()
    }
  }

  async updateMenu() {
    const revision = ++this.revision
    const actions: MenuItemConstructorOptions[] = [
      { label: '打开控制台', click: this.show },
      { label: '退出 WocowPrivacyEnvs', click: () => app.quit() },
    ]
    try {
      const [settings, presets, snapshot] = await Promise.all([
        this.engine.getSettings(), this.engine.getPresets(),
        this.engine.getSnapshot().catch(error => { console.error('快照不可用', error); return null }),
      ])
      const active = presets.find(p => p.id === settings.activePresetId)
      const available = !this.busy && !settings.firewallConfig.pendingConfirmation
      const mode = (wirelessMode: WirelessMode, label: string): MenuItemConstructorOptions => ({
        label, type: 'radio', checked: settings.wirelessMode === wirelessMode,
        click: () => void this.run(async () => { await this.engine.saveSettings({ wirelessMode }) }),
      })
      const escape = (label: string) => label.replaceAll('&', '&&')
      actions.unshift(
        { label: active ? '当前预设: ' + escape(active.name) : '当前状态: 原始环境', enabled: false },
        { type: 'separator' },
        { label: '快速切换地区', enabled: available && this.admin,
          submenu: presets.map((p): MenuItemConstructorOptions => ({
            label: escape(p.name), type: 'checkbox', checked: p.id === active?.id,
            click: () => void this.run(() => this.engine.applyPreset(p.id)),
          })) },
        { label: '无线防护模式', enabled: available, submenu: [mode('compatible', '兼容安全档'), mode('strict', '极严隔离档')] },
        { type: 'separator' },
        { label: '一键还原原始快照', enabled: available && this.admin && !!snapshot,
          click: () => void this.run(() => this.engine.restoreSnapshot()) },
      )
    } catch (error) {
      console.error('无法更新托盘菜单', error)
    }
    if (revision === this.revision && !this.tray.isDestroyed()) {
      this.tray.setContextMenu(Menu.buildFromTemplate(actions))
    }
  }

  destroy() { this.tray.destroy() }
}
