const fs = require('fs');
const vm = require('vm');
const script = fs.readFileSync('app/static/app.js', 'utf8');
new vm.Script(script);
new vm.Script(fs.readFileSync('app/static/theme.js', 'utf8'));
new vm.Script(fs.readFileSync('app/static/recon.js', 'utf8'));
new vm.Script(fs.readFileSync('app/static/router.js', 'utf8'));
new vm.Script(fs.readFileSync('app/static/dashboard.js', 'utf8'));
new vm.Script(fs.readFileSync('app/static/research.js', 'utf8'));
new vm.Script(fs.readFileSync('app/static/export.js', 'utf8'));
new vm.Script(fs.readFileSync('app/static/scan-summary.js', 'utf8'));
new vm.Script(fs.readFileSync('app/static/reviews.js', 'utf8'));
for (const name of ['insights', 'map-model', 'flat-views', 'map-ui', 'asset-map']) {
  require('child_process').execFileSync(process.execPath, ['--input-type=module', '--check'], {input: fs.readFileSync(`app/static/${name}.js`)});
}
console.log('Frontend JavaScript syntax OK');
