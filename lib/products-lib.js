const DEFAULT_PRODUCTS = [
  {id:'prod-demo-toffee',category:'Starter Pack',title:'ZALASTRAA Starter Pack',description:'Shop accounting sheet, WhatsApp message templates and website checklist — instant download after payment.',price:1,image:'https://images.unsplash.com/photo-1618005182384-a83a8bd57fbe?auto=format&fit=crop&w=900&q=80',downloadUrl:'zalastra-1-rupee-pack.zip'},
  {id:'prod-obsidian-ui',category:'Design System',title:'Obsidian Design System v4',description:'Premium dark CSS design tokens plus a ready components HTML kit — buttons, cards, forms and pricing you can copy into any project.',price:2499,image:'https://images.unsplash.com/photo-1555066931-4365d14bab8c?auto=format&fit=crop&w=900&q=80',downloadUrl:'obsidian-design-system.zip'},
  {id:'prod-ai-agent-kit',category:'AI Agent Kit',title:'Autonomous Agent Starter Kit',description:'Agent prompt templates, a step-by-step agent workflow guide and a runnable Node.js agent starter you can extend.',price:3999,image:'https://images.unsplash.com/photo-1639322537228-f710d846310a?auto=format&fit=crop&w=900&q=80',downloadUrl:'autonomous-agent-starter-kit.zip'},
  {id:'prod-framer-monolith',category:'Website Template',title:'Monolith Landing Page Template',description:'A ready premium landing-page HTML template — edit the text in one file and publish anywhere.',price:1499,image:'https://images.unsplash.com/photo-1614850523459-c2f4c699c52e?auto=format&fit=crop&w=900&q=80',downloadUrl:'monolith-landing-template.zip'},
];
function dbConfigured(){ return !!(process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY); }
async function sb(path, options={}){
  const res = await fetch(`${process.env.SUPABASE_URL.replace(/\/$/,'')}/rest/v1/${path}`, {
    ...options,
    headers:{ apikey:process.env.SUPABASE_SERVICE_ROLE_KEY, Authorization:`Bearer ${process.env.SUPABASE_SERVICE_ROLE_KEY}`, 'Content-Type':'application/json', ...(options.headers||{}) },
  });
  const text = await res.text(); let data=null;
  try{ data = text ? JSON.parse(text) : null; }catch(e){ data=text; }
  if(!res.ok) throw new Error(`Database error (${res.status}): ${typeof data==='string'?data:JSON.stringify(data)}`);
  return data;
}
function toClient(r){ return {id:r.id, category:r.category||'Digital Product', title:r.title, description:r.description||'', price:Number(r.price), image:r.image||'', downloadUrl:r.download_url||''}; }
async function getProducts(){
  if(!dbConfigured()) return {products:DEFAULT_PRODUCTS, source:'default'};
  try{
    const rows = await sb('products?select=*&order=updated_at.asc');
    if(!rows || rows.length===0) return {products:DEFAULT_PRODUCTS, source:'default'};
    return {products:rows.map(toClient), source:'database'};
  }catch(e){ console.error('Products load error:', e.message); return {products:DEFAULT_PRODUCTS, source:'error'}; }
}
function validateProducts(list){
  if(!Array.isArray(list)) return 'Products list is required.';
  if(list.length===0) return 'At least one product is required (empty catalog would restore defaults).';
  if(list.length>100) return 'Too many products (maximum 100).';
  const titles=new Set(); const ids=new Set();
  for(const p of list){
    if(!p || !/^[A-Za-z0-9_-]{1,80}$/.test(String(p.id||'')) || !String(p.title||'').trim()) return 'Every product needs a valid id and title.';
    if(ids.has(p.id)) return 'Two products cannot have the same id.';
    ids.add(p.id);
    const img = String(p.image||'').trim();
    if(img && !/^(https:\/\/|\/(?!\/))/.test(img)) return `Image link for "${p.title}" must start with https:// or /.`;
    const dl = String(p.downloadUrl||'').trim();
    if(dl && (!/^(https:\/\/\S+|\/(?!\/)\S*|storage:product-files\/[A-Za-z0-9][A-Za-z0-9._-]*\.(zip|pdf|html|txt|css|js|md|xlsx|docx)|[A-Za-z0-9][A-Za-z0-9._-]*\.(zip|pdf|html|txt|css|js|md|xlsx|docx))$/i.test(dl) || (!/^https:\/\//i.test(dl) && dl.includes('..')))) return `Download for "${p.title}" must be an uploaded file, an https:// link or a plain file name like my-pack.zip.`;
    if(titles.has(p.title.trim())) return 'Two products cannot have the same title.';
    titles.add(p.title.trim());
    if(String(p.title).length>120 || String(p.description||'').length>1000 || String(p.category||'').length>60 || String(p.image||'').length>500 || String(p.downloadUrl||'').length>500) return 'A product field is too long.';
    const price = Number(p.price);
    if(!Number.isInteger(price) || price<=0 || price>1000000) return `Price for "${p.title}" must be a whole rupee amount above 0.`;
  }
  return null;
}
async function saveProducts(list){
  if(!dbConfigured()) throw new Error('Database is not configured. Add SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in Vercel.');
  const rows = list.map(p=>({id:String(p.id), title:String(p.title).trim(), price:Number(p.price), description:String(p.description||''), category:String(p.category||'Digital Product'), image:String(p.image||''), download_url:String(p.downloadUrl||p.download_url||''), updated_at:new Date().toISOString()}));
  const existing = await sb('products?select=id,download_url');
  const oldUrl = {}; for(const r of (existing||[])) oldUrl[r.id]=r.download_url;
  for(const r of rows) if(!r.download_url && oldUrl[r.id]) r.download_url = oldUrl[r.id];
  const keep = new Set(rows.map(r=>r.id));
  for(const r of (existing||[])) if(!keep.has(r.id)) await sb(`products?id=eq.${encodeURIComponent(r.id)}`, {method:'DELETE'}); // first: freed titles can be reused
  if(rows.length) await sb('products?on_conflict=id', {method:'POST', headers:{Prefer:'resolution=merge-duplicates,return=minimal'}, body:JSON.stringify(rows)});
  return rows.map(toClient);
}
module.exports = { DEFAULT_PRODUCTS, dbConfigured, getProducts, saveProducts, validateProducts };
