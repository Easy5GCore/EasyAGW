// Monaco, bundled locally (the CSP allows no CDN). Loaded only by the pages that edit text.
import * as monaco from 'monaco-editor'
import Editor, { DiffEditor, loader } from '@monaco-editor/react'
import EditorWorker from 'monaco-editor/esm/vs/editor/editor.worker?worker'
import { useTheme } from '@/lib/theme'

self.MonacoEnvironment = { getWorker: () => new EditorWorker() }
loader.config({ monaco })

const options = { minimap: { enabled: false }, automaticLayout: true, scrollBeyondLastLine: false, fontSize: 13 }

export function CodeEditor({ value, language, onChange, readOnly, path }: { value: string; language: string; onChange?: (v: string) => void; readOnly?: boolean; path: string }) {
  const [theme] = useTheme()
  return <Editor height="100%" path={path} language={language} value={value} theme={theme === 'dark' ? 'vs-dark' : 'vs'} onChange={(v) => onChange?.(v ?? '')} options={{ ...options, readOnly }} />
}

export function CodeDiff({ original, modified, language }: { original: string; modified: string; language: string }) {
  const [theme] = useTheme()
  return <DiffEditor height="100%" original={original} modified={modified} language={language} theme={theme === 'dark' ? 'vs-dark' : 'vs'} options={{ ...options, readOnly: true }} />
}
