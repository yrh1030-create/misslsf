// Run with Node + Playwright and an installed Chromium browser. All HTTP is mocked.
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const fs = require('node:fs/promises');
const path = require('node:path');
const root = path.resolve(__dirname, '../control-plane/internal/webguest/assets');
const host = 'https://join.example.invalid';
const code = 'A234-BCDE-9876';
const text = '在准备使用的手机或电脑上打开 ' + host + '/join\n邀请码　' + code +
  '\n10 分钟内输入，点「生成配置」。仅限一台设备，请勿转发。';

async function main() {
  const browser = await chromium.launch({channel:process.env.TEST_BROWSER || 'msedge', headless:true});
  try {
    console.log('Chromium',browser.version());
    for (const variant of ['wechat','qq','windows','android','partial','blocked']) {
      const mobile = variant !== 'windows';
      const context = await browser.newContext({
        userAgent: ({wechat:'MicroMessenger/8',qq:'QQ/8',windows:'Windows NT',android:'Android'})[variant] || 'Android',
        viewport:mobile ? {width:375,height:780} : {width:1280,height:800}
      });
      const page = await context.newPage();
      if (variant === 'blocked') await page.addInitScript(() => {
        const click = HTMLAnchorElement.prototype.click;
        let blocked = false;
        HTMLAnchorElement.prototype.click = function() {
          if (!blocked) { blocked = true; return; }
          click.call(this);
        };
      });
      page.setDefaultTimeout(8000);
      const errors = [], downloads = [];
      page.on('pageerror', err => errors.push(err.message));
      page.on('download', d => downloads.push(d));
      let preview = 0, body, attempts = 0, requests = 0, ended = false;
      let ready = variant === 'partial' ? 1 : 2;
      const nodes = [{nodeRef:'n1',nodeAlias:'东京'},{nodeRef:'n2',nodeAlias:'俄勒冈'}];
      await page.route('**/*', async route => {
        const req = route.request(), url = new URL(req.url());
        assert.equal(url.origin,host);
        assert.equal(url.search,'');
        const p = url.pathname;
        if (!p.startsWith('/join/v3/')) {
          const file = p === '/join' ? 'join.html' : path.basename(p);
          return route.fulfill({path:path.join(root,file)});
        }
        requests++;
        assert(!/privateKey|private-key|proxies:/.test(req.postData() || ''));
        assert.equal(req.headers()['x-join-session'].length,64);
        if (p.endsWith('/preview')) {
          preview++;
          assert.equal(req.postDataJSON().code,code.replaceAll('-',''));
          return route.fulfill({json:{nodes,preview:'proof',displayName:'示例',quotaSummary:'20 GB'}});
        }
        if (p.endsWith('/redeem')) {
          attempts++;
          if (attempts === 1) {
            body = req.postDataJSON();
            assert.notEqual(body.nodeKeys[0].publicKey,body.nodeKeys[1].publicKey);
            if (variant === 'windows') return route.abort();
          }
          assert.deepEqual(req.postDataJSON(),body);
          return route.fulfill({json:{jobId:'job_' + 'a'.repeat(32)}});
        }
        if (ended) return route.fulfill({status:410,json:{}});
        if (p.endsWith('/events')) return route.fulfill({status:204});
        if (p.endsWith('/prepare')) return route.fulfill({json:{
          nodes:nodes.slice(0,ready).map((node,i) => ({...node,
            expectedClientPublicKey:body.nodeKeys[i].publicKey,serverPublicKey:Buffer.alloc(32,7).toString('base64'),
            endpointHost:'192.0.2.1',endpointPort:51820,assignedTunnelIp:'10.0.0.3/32',mtu:1380})),
          suggestedFilename:'misslsf-test-v' + ready + '.yaml'
        }});
        return route.fulfill({json:{nodes:nodes.map((node,i) => ({...node,status:i<ready?'ready':'offline'}))}});
      });
      await page.goto(host+'/join');
      if (variant === 'wechat'||variant === 'qq') {
        await page.locator('#chat').waitFor();
        assert.equal(await page.locator('#code').count(),0);
        assert.equal(requests,0);
      } else {
        for (const invalid of [text.replace('join.example','foreign.example'),code+' '+code,text+' extra','DEMO-ONLY-TEST']) {
          await page.fill('#code',invalid);
          await page.click('#start');
        }
        await page.fill('#code',variant==='windows'?' a234 bcde 9876 ':text);
        assert.equal(requests,0);
        await page.click('#start');
        await page.locator('#save').waitFor();
        assert.equal(preview,1);
        assert.equal(attempts,variant==='windows'?2:1);
        assert.equal(await page.inputValue('#code'),'');
        if (variant === 'blocked') {
          assert.equal(downloads.length,0);
          await Promise.all([page.waitForEvent('download'),page.click('#save')]);
        }
        if (variant === 'partial') {
          assert.equal(downloads.length,0);
          const paused = requests;
          await page.evaluate(() => {
            Object.defineProperty(document, 'hidden', {configurable:true,value:true});
            document.dispatchEvent(new Event('visibilitychange'));
          });
          await page.waitForTimeout(3200);
          assert.equal(requests,paused);
          await page.evaluate(() => {
            delete document.hidden;
            document.dispatchEvent(new Event('visibilitychange'));
          });
          await Promise.all([page.waitForEvent('download'),page.click('#save')]);
          ready=2;
          await page.click('#wait');
          await page.getByText('保存完整版',{exact:true}).waitFor();
          assert.equal(downloads.length,1);
          await Promise.all([page.waitForEvent('download'),page.click('#save')]);
        }
        await page.waitForTimeout(3300);
        assert.equal(downloads.length,variant==='partial'?2:1);
        const yaml = await fs.readFile(await downloads.at(-1).path(),'utf8');
        if (process.env.MIHOMO_TEST_BIN) {
          const {spawnSync} = require('node:child_process');
          const file = await downloads.at(-1).path();
          const check = spawnSync(process.env.MIHOMO_TEST_BIN,['-t','-d',path.dirname(file),'-f',file],
            {windowsHide:true,timeout:15000});
          assert.equal(check.status,0,'Mihomo rejected generated YAML');
        }
        assert.equal((yaml.match(/type: wireguard/g)||[]).length,2);
        assert.equal(new Set(yaml.match(/private-key: .+/g)).size,2);
        assert(!yaml.includes(code));
        assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
        assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
        ended=true;
        await page.click('#save');
        await page.locator('#entry').waitFor();
        assert.equal(await page.isVisible('#save'),false);
        const total=requests;
        await page.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')));
        assert.equal(requests,total);
      }
      assert.deepEqual(errors,[]);
      await context.close();
      console.log('passed',variant);
    }
  } finally {await browser.close();}
}
main().catch(e=>{console.error(e.message);process.exitCode=1;});
