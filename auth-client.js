const $=id=>document.getElementById(id);
if(window.PASSKEY_MODE){
 const api=async(url,body,headers={})=>{const r=await fetch(url,{method:body?"POST":"GET",headers:body?{"Content-Type":"application/json",...headers}:headers,body:body?JSON.stringify(body):undefined,credentials:"same-origin"});const data=await r.json().catch(()=>({error:"Ungültige Serverantwort."}));if(!r.ok)throw new Error(data.error||"Anfrage fehlgeschlagen.");return data};
 const status=t=>{$("accountStatus").textContent=t};
 $("loginBtn").addEventListener("click",async()=>{
  const button=$("loginBtn");button.disabled=true;
  try{const user=await api("/api/auth/password/login",{username:$("username").value.trim(),password:$("password").value});await window.__passkeySetAccount(user);status("Erfolgreich angemeldet als "+user.username+".")}
  catch(e){status(e.message||"Anmeldung fehlgeschlagen.")}
  finally{button.disabled=false}
 });
 $("logoutBtn").addEventListener("click",async()=>{
  const button=$("logoutBtn");button.disabled=true;
  try{await api("/api/auth/logout",{});window.__passkeyLogout();status("Du wurdest abgemeldet.")}
  catch(e){status(e.message||"Abmelden fehlgeschlagen.")}
  finally{button.disabled=false}
 });
 $("legacyImport").addEventListener("change",async e=>{
  const file=e.target.files?.[0];if(!file)return;
  try{const payload=JSON.parse(await file.text());const result=await api("/api/game/import",payload);const current=await api("/api/auth/session");await window.__passkeySetAccount({...current,save:result.save});status("Alter Spielstand wurde erfolgreich übernommen.")}
  catch(err){status(err.message||"Import fehlgeschlagen.")}
  finally{e.target.value=""}
 });
 try{const user=await api("/api/auth/session");await window.__passkeySetAccount(user);status("Automatisch angemeldet als "+user.username+".")}
 catch(e){if(e.message!=="Nicht angemeldet.")status(e.message)}
}
