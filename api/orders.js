const { verifyAdmin } = require('../lib/admin-auth');
const { dbConfigured, getAllPurchases } = require('../lib/auth-lib');
module.exports = async function handler(req, res){
  if(req.method!=='GET') return res.status(405).json({ok:false,error:'Method not allowed'});
  if(!verifyAdmin(req)) return res.status(401).json({ok:false,error:'Admin login required.'});
  if(!dbConfigured()) return res.status(200).json({ok:true,orders:[],source:'none'});
  try{ const orders = await getAllPurchases(); return res.status(200).json({ok:true,orders,source:'database'}); }
  catch(e){ console.error('Orders load error:',e.message); return res.status(500).json({ok:false,error:'Could not load orders from the database.'}); }
};
