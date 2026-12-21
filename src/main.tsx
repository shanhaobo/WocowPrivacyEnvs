import './tauriBridge'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import './index.css'
import { notifyWindowReady } from './tauriBridge'

const root = document.getElementById('root')
if (!root) throw new Error('Missing renderer root')
createRoot(root).render(<StrictMode><App /></StrictMode>)

// Reveal the native window on the next frame so there is zero white flash.
requestAnimationFrame(() => {
  notifyWindowReady()
})
