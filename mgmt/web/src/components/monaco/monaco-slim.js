// Vite aliases the bare "monaco-editor" import to this module so the bundle carries only the editor core and the
// languages the gateway's files use (the full entry adds TypeScript, HTML and CSS services and ~60 grammars).
export * from 'monaco-editor/esm/vs/editor/edcore.main.js'
import 'monaco-editor/esm/vs/basic-languages/yaml/yaml.contribution.js'
import 'monaco-editor/esm/vs/basic-languages/ini/ini.contribution.js'
