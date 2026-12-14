const $=id=>document.getElementById(id);
if(window.PASSKEY_MODE){
 const {startRegistration,startAuthentication}=await import("https://esm.sh/@simplewebauthn/browser@13.2.2");
 const api=async(url,body)=>{const r=await fetch(url,{method:body?"POST":"GET",headers:body?{"Content-Type":"application/json"}:{},body:body?JSON.stringify(body):undefined,credentials:"same-origin"});const data=await r.json().catch(()=>({error:"Ungültige Serverantwort."}));if(!r.ok)throw new Error(data.error||"Anfrage fehlgeschlagen.");return data};
 const status=t=>{$("accountStatus").textContent=t};
 const run=async(button,fn)=>{button.disabled=true;try{await fn()}catch(e){status(e.message||"Das hat nicht geklappt.")}finally{button.disabled=false}};
 const setupField=$("adminSetupCode");
 const updateAdminField=()=>{setupField.style.display=$("username").value.trim().toLowerCase()==="kng_lianus"?"":"none"};
 $("username").addEventListener("input",updateAdminField);
 $("passkeyRegisterBtn").addEventListener("click",()=>run($("passkeyRegisterBtn"),async()=>{
  const username=$("username").value.trim();
  if(!/^[a-zA-Z0-9_]{3,20}$/.test(username))throw new Error("Bitte einen gültigen Nutzernamen eingeben (3–20 Zeichen).");
  if(!window.isSecureContext||!window.PublicKeyCredential)throw new Error("Passkeys benötigen HTTPS und einen aktuellen Browser.");
  status("Passkey wird vorbereitet …");
  const body={username};
  if(username.toLowerCase()==="kng_lianus")body.setupCode=setupField.value;
  const options=await api("/api/auth/register/options",body);
  const response=await startRegistration({optionsJSON:options});
  const user=await api("/api/auth/register/verify",response);
  await window.__passkeySetAccount(user);
  setupField.value="";
  status("Passkey erstellt. Du bist angemeldet.");
 }));
 $("passkeyLoginBtn").addEventListener("click",()=>run($("passkeyLoginBtn"),async()=>{
  const username=$("username").value.trim();
  if(!/^[a-zA-Z0-9_]{3,20}$/.test(username))throw new Error("Bitte zuerst deinen Nutzernamen eingeben.");
  if(!window.isSecureContext||!window.PublicKeyCredential)throw new Error("Passkeys benötigen HTTPS und einen aktuellen Browser.");
  status("Passkey-Anmeldung wird vorbereitet …");
  const options=await api("/api/auth/login/options",{username});
  const response=await startAuthentication({optionsJSON:options});
  const user=await api("/api/auth/login/verify",response);
  await window.__passkeySetAccount(user);
  status("Erfolgreich mit Passkey angemeldet.");
 }));
 $("logoutBtn").addEventListener("click",()=>run($("logoutBtn"),async()=>{
  await api("/api/auth/logout",{});
  window.__passkeyLogout();
  status("Du wurdest abgemeldet.");
 }));
 $("legacyImport").addEventListener("change",async e=>{
  const file=e.target.files?.[0];if(!file)return;
  try{
   const payload=JSON.parse(await file.text());
   const result=await api("/api/game/import",payload);
   const current=await api("/api/auth/session");
   await window.__passkeySetAccount({...current,save:result.save});
   status("Alter Spielstand wurde erfolgreich übernommen.");
  }catch(err){status(err.message||"Import fehlgeschlagen.");}
  finally{e.target.value=""}
 });
 try{
  if(!window.isSecureContext)throw new Error("Passkeys benötigen eine sichere HTTPS-Verbindung.");
  const user=await api("/api/auth/session");
  await window.__passkeySetAccount(user);
  status("Automatisch angemeldet als "+user.username+".");
 }catch(e){if(e.message!=="Nicht angemeldet.")status(e.message)}
}
