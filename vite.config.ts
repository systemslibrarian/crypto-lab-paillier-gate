import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  build: { target: 'es2022' },
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'paillier-gate-python-kit.zip', prefix: 'paillier-gate-python-kit' }),
  ],
  base: '/crypto-lab-paillier-gate/',
});