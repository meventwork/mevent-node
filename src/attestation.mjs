import {sign,verify,createPrivateKey,createPublicKey} from 'node:crypto';
const hex32=/^0x[0-9a-f]{64}$/;
export function canonical(a){
 if(!a||typeof a.operator!=='string'||! /^[a-zA-Z0-9_-]{1,128}$/.test(a.operator)||typeof a.chainId!=='string'||! /^[1-9][0-9]{0,77}$/.test(a.chainId)||!hex32.test(a.blockHash)||!hex32.test(a.eventCommitment)||typeof a.sequence!=='string'||! /^(0|[1-9][0-9]{0,77})$/.test(a.sequence)||typeof a.recipient!=='string'||! /^[a-zA-Z0-9_-]{1,128}$/.test(a.recipient))throw new TypeError('Invalid attestation');
 return Buffer.from(JSON.stringify(['mevent-delivery-v1',a.operator,a.chainId,a.blockHash,a.eventCommitment,a.sequence,a.recipient]),'utf8');
}
function privateEd25519(key){const k=key?.type==='private'?key:createPrivateKey(key);if(k.asymmetricKeyType!=='ed25519')throw new TypeError('Expected Ed25519 private key');return k}
function publicEd25519(key){const k=key?.type==='public'?key:createPublicKey(key);if(k.asymmetricKeyType!=='ed25519')throw new TypeError('Expected Ed25519 public key');return k}
export function signAttestation(attestation,key){return sign(null,canonical(attestation),privateEd25519(key)).toString('hex')}
export function verifyAttestation(attestation,signature,trustedPublicKey){
 if(typeof signature!=='string'||! /^[0-9a-f]{128}$/.test(signature))return false;
 try{return verify(null,canonical(attestation),publicEd25519(trustedPublicKey),Buffer.from(signature,'hex'))}catch{return false}
}
