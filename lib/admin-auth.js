const crypto = require('crypto');
function secret(){ const s = process.env.AUTH_SECRET || ''; return s.length>=16 ? s : ''; } // fail closed: never sign with the admin password itself
function signAdmin(){
  if(!secret()) return '';
  const body = Buffer.from(JSON.stringify({admin:true, exp:Math.floor(Date.now()/1000)+4*3600})).toString('base64url');
  const sig = crypto.createHmac('sha256', secret()).update(body).digest('base64url');
  return body+'.'+sig;
}
function verifyAdmin(req){
  const m = (req.headers.cookie||'').match(/(?:^|;\s*)zalastraa_admin=([^;]+)/);
  if(!m || !secret()) return false;
  try{
    const parts = decodeURIComponent(m[1]).split('.'); if(parts.length!==2) return false; const [body,sig]=parts;
    const expected = crypto.createHmac('sha256', secret()).update(body||'').digest('base64url');
    const a=Buffer.from(sig||''), b=Buffer.from(expected);
    if(a.length!==b.length || !crypto.timingSafeEqual(a,b)) return false;
    const p = JSON.parse(Buffer.from(body,'base64url').toString('utf8'));
    return p.admin===true && p.exp > Math.floor(Date.now()/1000);
  }catch(e){ return false; }
}
module.exports = { signAdmin, verifyAdmin };
