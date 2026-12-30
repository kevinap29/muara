import { defineConfig, type Plugin } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import tailwindcss from '@tailwindcss/vite';

function stripCrossorigin(): Plugin {
  return {
    name: 'strip-crossorigin',
    transformIndexHtml: {
      order: 'post',
      handler(html) {
        return html.replace(/\s+crossorigin(?:="[^"]*")?/gi, '');
      }
    }
  };
}

export default defineConfig({
  base: '/assets/',
  plugins: [tailwindcss(), svelte(), stripCrossorigin()],
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      '/admin/api': {
        target: 'http://127.0.0.1:8201',
        changeOrigin: true,
        configure(proxy) {
          proxy.on('proxyReq', (proxyReq) => {
            if (proxyReq.getHeader('origin')) {
              proxyReq.setHeader('origin', 'http://127.0.0.1:8201');
            }
            if (proxyReq.getHeader('sec-fetch-site')) {
              proxyReq.setHeader('sec-fetch-site', 'same-origin');
            }
          });
        }
      }
    }
  },
  build: {
    outDir: '../src/Muara.Server/wwwroot',
    emptyOutDir: true,
    cssCodeSplit: false,
    modulePreload: { polyfill: false },
    rolldownOptions: {
      output: {
        codeSplitting: false,
        entryFileNames: 'js/app.js',
        chunkFileNames: 'js/[name].js',
        assetFileNames: (assetInfo) =>
          assetInfo.names?.some((name) => name.endsWith('.css'))
            ? 'css/app.css'
            : 'assets/[name][extname]'
      }
    }
  }
});
