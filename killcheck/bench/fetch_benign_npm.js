// Installs popular npm packages WITHOUT running their scripts, into /data/ben/npm_proj (the benign baseline).
// Run in a node image:  docker run --rm -u node -v we_benign_data:/data -v "$PWD/killcheck/bench/fetch_benign_npm.js:/f.js:ro" \
//   --cap-drop ALL --security-opt no-new-privileges node:20-slim node /f.js
const { spawnSync } = require('child_process');
const big = ('webpack webpack-cli eslint jest typescript next react react-dom vue @angular/cli babel-loader @babel/core prettier mocha ' +
  'express gulp grunt-cli lerna rollup vite esbuild sass node-sass puppeteer electron-builder sharp bcrypt sqlite3 core-js husky nodemon ' +
  'pm2 yarn create-react-app storybook @nestjs/core @nestjs/cli firebase-tools aws-sdk cypress playwright').split(' ');
require('fs').mkdirSync('/data/ben/npm_proj', { recursive: true });
const r = spawnSync('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', '--prefix', '/data/ben/npm_proj', ...big], { encoding: 'utf8' });
console.log('npm exit', r.status, (r.stderr || '').slice(-200));
