const { getProducts, saveProducts, validateProducts } = require('../lib/products-lib');
const { verifyAdmin } = require('../lib/admin-auth');
const { originOk, bodyTooLarge } = require('../lib/security');
module.exports = async function handler(req, res){
  if(req.method==='GET'){
    const {products, source} = await getProducts();
    const admin = verifyAdmin(req);
    // Paid file locations are never public; only a logged-in admin sees them (to edit).
    const safe = admin ? products : products.map(p=>({id:p.id,category:p.category,title:p.title,description:p.description,price:p.price,image:p.image}));
    return res.status(200).json({ok:true, source, products:safe});
  }
  if(req.method==='POST'){
    if(!originOk(req)) return res.status(403).json({ok:false,error:'Bad origin.'});
    if(bodyTooLarge(req, 200000)) return res.status(413).json({ok:false,error:'Request too large.'});
    if(!verifyAdmin(req)) return res.status(401).json({ok:false, error:'Admin login required. Open #admin and log in again.'});
    const list = req.body && req.body.products;
    const err = validateProducts(list);
    if(err) return res.status(400).json({ok:false, error:err});
    try{
      const products = await saveProducts(list);
      return res.status(200).json({ok:true, products});
    }catch(e){
      console.error('Products save error:', e.message);
      return res.status(500).json({ok:false, error:'Could not save products live. Check the products table SQL was run in Supabase, then try again.'});
    }
  }
  return res.status(405).json({ok:false, error:'Method not allowed'});
};
