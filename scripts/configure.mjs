import {writeFile} from 'node:fs/promises';
const url=process.env.UD_PUBLIC_URL,key=process.env.UD_PUBLIC_KEY;
if(!url||!key)throw Error('Set UD_PUBLIC_URL (Supabase project URL) and UD_PUBLIC_KEY (publishable key)');
if(key.startsWith('sb_secret_'))throw Error('Private keys are forbidden in browser configuration');
if(key.startsWith('eyJ')){const claims=JSON.parse(Buffer.from(key.split('.')[1],'base64url').toString());if(claims.role!=='anon')throw Error('Only anon JWT keys are public')}
const origin=new URL(url).origin;
if(!origin.startsWith('https://')&&!/^http:\/\/(localhost|127\.0\.0\.1):\d+$/.test(origin))throw Error('HTTPS required');
await writeFile(new URL('../public/config.js',import.meta.url),'// Public configuration; safe for the static host.\nwindow.UD_CONFIG='+JSON.stringify({supabaseUrl:origin,publishableKey:key},null,2)+';\n');
console.log('Public configuration saved; run npm run build.');
