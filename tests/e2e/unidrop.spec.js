import {test,expect} from '@playwright/test';
import {fileURLToPath} from 'node:url';
import {readFileSync} from 'node:fs';
const __dirname=fileURLToPath(new URL('.',import.meta.url));
const HOME=process.env.E2E_URL||'http://localhost:8788/';
const CREATION=process.env.UD_TEST_CREATE_CODE||(process.env.UD_TEST_CODE_FILE?readFileSync(process.env.UD_TEST_CODE_FILE,'utf8').match(/^[a-f0-9]{64}$/m)?.[0]:'');
import path from 'node:path';
async function create(page){
 await page.goto(HOME);
 await page.getByRole('button',{name:'Создать пространство',exact:true}).click();
 await page.getByLabel('Код создания',{exact:true}).fill(CREATION);await page.getByRole('button',{name:'Создать',exact:true}).click();
 await expect(page.getByText('Сохраните ключ владельца')).toBeVisible();
 const code=(await page.locator('#code-display').textContent()).replace(/\s/g,'');
 await page.locator('#modal input[type=checkbox]').check();
 await page.getByRole('button',{name:'Продолжить',exact:true}).click();
 await page.getByRole('button',{name:'Настройки',exact:true}).click();await page.locator('#locked').uncheck();await page.getByRole('button',{name:'Сохранить настройки'}).click();await expect(page.getByText('Настройки сохранены',{exact:true})).toBeVisible();await page.getByRole('button',{name:'Буфер',exact:true}).click();
 return code;
}
async function add(page,text){
 await page.getByRole('button',{name:'Добавить текст',exact:true}).click();
 await page.getByRole('textbox',{name:'Содержимое'}).fill(text);
 await page.getByRole('button',{name:'Добавить',exact:true}).click();
 await expect(page.locator('#modal')).not.toBeVisible();
}
test('two independent devices: text, link, image, file, sync, restore, conflict and revoke',async({browser})=>{
 const a=await browser.newContext({viewport:{width:1600,height:1000}});const b=await browser.newContext();
 const p=await a.newPage(), q=await b.newPage();
 const errors=[];p.on('pageerror',e=>errors.push(e.message));q.on('pageerror',e=>errors.push(e.message));
 const code=await create(p);
 await q.goto(HOME);await q.locator('#join-code').fill(code);await q.getByRole('button',{name:'Подключиться',exact:true}).click();
 await expect(q.locator('#welcome')).not.toBeVisible();
 await add(p,'Hello from computer 🌙');
 await expect(q.locator('#feed')).toContainText('Hello from computer 🌙');
 await add(q,'https://example.com/path');await expect(p.locator('#feed')).toContainText('example.com');
 await p.locator('#file-input').setInputFiles({name:'sample.txt',mimeType:'text/plain',buffer:Buffer.from('file from computer')});
 await expect(q.locator('#feed')).toContainText('sample.txt');
 await q.locator('#image-input').setInputFiles(path.join(__dirname,'../../public/icon-192.png'));
 await expect(p.locator('#feed .thumb')).toBeVisible();
 await expect.poll(()=>p.locator('#feed .thumb').evaluate(img=>img.naturalWidth)).toBeGreaterThan(0);
 const downloadPromise=p.waitForEvent('download');await p.locator('.item.file').getByRole('button',{name:'Скачать',exact:true}).click();const download=await downloadPromise;expect(download.suggestedFilename()).toBe('sample.txt');
 await p.locator('.item.text').getByRole('button',{name:'Закрепить',exact:true}).click();
 await expect(q.locator('.item.text .pinned')).toBeVisible();
 await q.locator('.item.text').getByRole('button',{name:'Действия с элементом'}).click();await q.getByRole('button',{name:'Редактировать',exact:true}).click();
 await q.getByRole('textbox',{name:'Содержимое'}).fill('Edited on phone');await q.getByRole('button',{name:'Сохранить',exact:true}).click();
 await expect(p.locator('#feed')).toContainText('Edited on phone');
 await p.locator('.item.text').getByRole('button',{name:'Удалить',exact:true}).click();await expect(q.locator('.item.text')).toHaveCount(0);
 await p.getByRole('button',{name:'Отменить',exact:true}).click();await expect(q.locator('.item.text')).toHaveCount(1);
 await b.setOffline(true);await add(p,'Offline recovery');await b.setOffline(false);await expect(q.locator('#feed')).toContainText('Offline recovery');
 await q.reload();await expect(q.locator('#feed')).toContainText('Edited on phone');
 // History is fetched before the WebSocket subscription has finished opening.
 // Confirm reconnect before asserting immediate push delivery of revocation.
 await expect(q.locator('#connection')).toContainText('на связи');
 await p.locator('#search').fill('sample.txt');await expect(p.locator('.item')).toHaveCount(1);await p.locator('#search').fill('');await expect(p.locator('.item')).toHaveCount(5);
 await p.screenshot({path:'test-results/desktop.png',fullPage:true,animations:'disabled'});
 await p.getByRole('button',{name:'Устройства',exact:false}).first().click();await expect(p.locator('.device-card')).toHaveCount(2);
 await p.locator('.device-card').filter({hasText:'Мой компьютер'}).last().getByRole('button',{name:'Отключить',exact:true}).click();await p.getByRole('button',{name:'Подтвердить',exact:true}).click();await expect(q.locator('#welcome')).toBeVisible();
 expect(errors).toEqual([]);await a.close();await b.close();
});
test('mobile: responsive layout, real code, safe text rendering and settings',async({browser})=>{
 const context=await browser.newContext({viewport:{width:390,height:844},isMobile:true,hasTouch:true});const page=await context.newPage();
 const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await create(page);await add(page,'public class Main {\n  String value = "UniDrop";\n}');await expect(page.locator('.item.code')).toBeVisible();
 await add(page,'Идея для следующего проекта ✨');
 await expect(page.locator('.item')).toHaveCount(2);await expect(page.locator('.item').last()).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await page.screenshot({path:'test-results/mobile.png',fullPage:true,animations:'disabled'});
 await add(page,'<img src=x onerror=alert(1)>');await expect(page.locator('.item')).toHaveCount(3);await expect(page.locator('#feed img[src=x]')).toHaveCount(0);
 await page.getByRole('button',{name:'Настройки',exact:true}).click();await page.locator('#theme').selectOption('light');await expect(page.locator('html')).toHaveAttribute('data-theme','light');
 await page.locator('#space-name').fill('Мой UniDrop');await page.locator('#retention').selectOption('86400');await page.getByRole('button',{name:'Сохранить настройки'}).click();await expect(page.locator('#space-label')).toHaveText('Мой UniDrop');
 await page.reload();await expect(page.locator('html')).toHaveAttribute('data-theme','light');expect(errors).toEqual([]);await context.close();
});
test('QR invitation with owner approval and a real edit conflict',async({browser})=>{
 const a=await browser.newContext(),b=await browser.newContext();const p=await a.newPage(),q=await b.newPage();
 await create(p);await add(p,'Concurrent note');
 await p.getByRole('button',{name:'Настройки',exact:true}).click();await p.locator('#locked').check();await p.getByRole('button',{name:'Сохранить настройки'}).click();await expect(p.getByText('Настройки сохранены',{exact:true})).toBeVisible();
 await p.locator('#qr').click();await expect.poll(()=>p.locator('.qr-image').evaluate(img=>img.naturalWidth)).toBeGreaterThan(0);
 const link=await p.locator('.invite-link').textContent();await q.goto(link);await q.locator('#modal').getByRole('button',{name:'Подключиться',exact:true}).click();
 await expect(q.locator('#welcome-error')).toContainText('Ожидаем подтверждения');await p.locator('#close-modal').click();await p.getByRole('button',{name:/Устройства/}).first().click();await p.getByRole('button',{name:'Разрешить',exact:true}).click();await expect(q.locator('#welcome')).not.toBeVisible({timeout:10000});
 await p.getByRole('button',{name:'Буфер',exact:true}).click();
 for(const page of [p,q]){await page.locator('.item.text').getByRole('button',{name:'Действия с элементом'}).click();await page.getByRole('button',{name:'Редактировать',exact:true}).click()}
 await p.getByRole('textbox',{name:'Содержимое'}).fill('First writer');await p.getByRole('button',{name:'Сохранить',exact:true}).click();
 await expect(p.locator('#modal')).not.toBeVisible();
 await q.getByRole('textbox',{name:'Содержимое'}).fill('Second writer');await q.getByRole('button',{name:'Сохранить',exact:true}).click();await expect(q.locator('#modal .error')).toContainText('уже изменён');
 await q.locator('#close-modal').click();await expect(q.locator('#feed')).toContainText('First writer');await a.close();await b.close();
});
