import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { RouterProvider } from '@tanstack/react-router'
import { Toaster } from 'sonner'
import { TooltipProvider } from '@/components/ui'
import { makeRouter } from '@/router'
import { ApiError } from '@/lib/api'
import { appPath, embed, withBase } from '@/lib/env'
import { postToParent } from '@/lib/embed'
import { applyTheme, getStoredTheme, useTheme } from '@/lib/theme'
import './index.css'

applyTheme(getStoredTheme())

const qc = new QueryClient({
  defaultOptions: { queries: { retry: (n, e) => !(e instanceof ApiError && e.status < 500) && n < 2, refetchOnWindowFocus: true } },
})
const router = makeRouter(qc)

window.addEventListener('easyagw:unauthorized', () => {
  qc.setQueryData(['me'], null)
  if (embed) {
    postToParent({ type: 'auth' })
    return
  }
  window.location.assign(withBase(`/login?next=${encodeURIComponent(appPath(location.pathname))}`))
})

function ThemedToaster() {
  const [theme] = useTheme()
  return <Toaster theme={theme} position="bottom-right" toastOptions={{ classNames: { toast: '!rounded-lg !border-line !bg-surface !text-fg !shadow-lg' } }} />
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={qc}>
      <TooltipProvider>
        <RouterProvider router={router} />
        <ThemedToaster />
      </TooltipProvider>
    </QueryClientProvider>
  </StrictMode>,
)
