import brotliPromise from 'brotli-wasm';
import { init as initZstd, compress as zstdCompressRaw, decompress as zstdDecompressRaw } from '@ioai/wasm-zstd';
import wasmUrl from '@ioai/wasm-zstd/wasm-zstd.wasm?url';

let brotli: any = null;
let zstdReady = false;

export async function initCompression() {
  const [b] = await Promise.all([
    brotliPromise,
    initZstd({ wasmUrl }).then(() => { zstdReady = true; }).catch(e => console.warn('Zstd init failed:', e))
  ]);
  brotli = b;
}

export async function gzipCompress(data: Uint8Array): Promise<Uint8Array> {
  const cs = new CompressionStream('gzip');
  const writer = cs.writable.getWriter();
  writer.write(data as any);
  writer.close();
  const res = new Response(cs.readable);
  return new Uint8Array(await res.arrayBuffer() as ArrayBuffer);
}

export async function gzipDecompress(data: Uint8Array): Promise<Uint8Array> {
  const ds = new DecompressionStream('gzip');
  const writer = ds.writable.getWriter();
  writer.write(data as any);
  writer.close();
  const res = new Response(ds.readable);
  return new Uint8Array(await res.arrayBuffer() as ArrayBuffer);
}

export async function brotliCompress(data: Uint8Array, quality: number = 11): Promise<Uint8Array> {
  if (!brotli) throw new Error('Brotli not initialized');
  return brotli.compress(data, { quality });
}

export async function brotliDecompress(data: Uint8Array): Promise<Uint8Array> {
  if (!brotli) throw new Error('Brotli not initialized');
  return brotli.decompress(data);
}

export async function zstdCompress(data: Uint8Array, level: number = 3): Promise<Uint8Array> {
  if (!zstdReady) throw new Error('Zstd not initialized');
  const compressed = zstdCompressRaw(data, level);
  const out = new Uint8Array(4 + compressed.length);
  new DataView(out.buffer, out.byteOffset, out.byteLength).setUint32(0, data.length, false);
  out.set(compressed, 4);
  return out;
}

export async function zstdDecompress(data: Uint8Array): Promise<Uint8Array> {
  if (!zstdReady) throw new Error('Zstd not initialized');
  const size = new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(0, false);
  const compressed = data.subarray(4);
  return zstdDecompressRaw(compressed, size);
}
