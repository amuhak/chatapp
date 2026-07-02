import { defineConfig } from 'vite';
import { createGzip } from 'node:zlib';
import { createReadStream, createWriteStream, cpSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { mkdir } from 'node:fs/promises';

// Sync copy the liboqs files to the public directory so Vite handles them natively
// This guarantees they are served at /dist/ for the dev server and packaged correctly for prod.
try {
  cpSync(
    resolve(__dirname, 'node_modules/@oqs/liboqs-js/dist'),
    resolve(__dirname, 'public/dist'),
    { recursive: true }
  );
  console.log('[liboqs-js] copied WASM/JS workers to public/dist');
} catch (err) {
  console.warn('[liboqs-js] failed to copy workers:', err);
}

import { readdir, stat } from 'node:fs/promises';

async function walkDir(dir) {
  const files = [];
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = resolve(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...await walkDir(fullPath));
    } else {
      files.push(fullPath);
    }
  }
  return files;
}

function customGzipPlugin() {
  let outDir = 'dist';
  return {
    name: 'custom-gzip',
    apply: 'build',
    enforce: 'post',
    configResolved(config) {
      outDir = config.build.outDir;
    },
    async closeBundle() {
      const files = await walkDir(outDir);
      for (const filePath of files) {
        if (!/\.(js|css|html|wasm)$/.test(filePath)) continue;
        
        const gzPath = `${filePath}.gz`;
        
        await new Promise((resolvePromise, reject) => {
          const source = createReadStream(filePath);
          const destination = createWriteStream(gzPath);
          const gzip = createGzip({ level: 9 });
          
          source.pipe(gzip).pipe(destination)
            .on('finish', resolvePromise)
            .on('error', reject);
        });
      }
      console.log(`[gzip] Compressed all static assets in ${outDir}`);
    }
  };
}

export default defineConfig({
  plugins: [
    customGzipPlugin(),
  ],
  build: {
    target: 'esnext',
    outDir: 'dist',
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('@oqs/liboqs-js')) {
            return 'pq-crypto';
          }
        },
      },
    },
  },
  optimizeDeps: {
    exclude: ['@oqs/liboqs-js'],
  },
  server: {
    proxy: {
      '/api': {
        target: 'http://localhost',
        changeOrigin: true,
      },
      '/peerjs': {
        target: 'http://localhost:9000',
        changeOrigin: true,
        ws: true,
      },
    },
  },
});
