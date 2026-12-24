// Only the verified app gets a scoped port. No general storage, RPC or wallet API.
const vault = 'sealed-vote-vault-v1';
const hex = (s,n) => typeof s === 'string' && s.length === n && /^[0-9a-f]+$/.test(s);
function sealed(raw) {
    if (typeof raw !== 'string' || raw.length > 2097152) return false;
    const e = JSON.parse(raw);
    return e.format === 'moderator-vote-vault' && e.version === 1 &&
        e.kdf.name === 'PBKDF2' && e.kdf.hash === 'SHA-256' && e.kdf.iterations === 310000 &&
        hex(e.kdf.salt,32) && e.cipher.name === 'AES-GCM' && hex(e.cipher.iv,24) &&
        typeof e.cipher.data === 'string' && e.cipher.data.length >= 32 &&
        e.cipher.data.length % 2 === 0 && hex(e.cipher.data,e.cipher.data.length);
}

function openStore(publisher) {
    return new Promise((resolve,reject) => {
        const request = indexedDB.open(publisher ? 'weeb3-publisher-testnet-v1' : 'weeb3-moderator-testnet-v1',1);
        request.onupgradeneeded = () => request.result.createObjectStore('private');
        request.onerror = request.onblocked = () => reject(Error('STORAGE_FAILED'));
        request.onsuccess = () => resolve(request.result);
    });
}

// Compare the complete prior envelope inside the same transaction as the write.
function access(db, live, change, key = vault, valid = sealed) {
    return new Promise((resolve,reject) => {
        const tx = db.transaction('private',change ? 'readwrite' : 'readonly',{durability:'strict'});
        const store = tx.objectStore('private');
        const get = store.get(key);
        let result;
        get.onsuccess = () => {
            result = get.result === undefined ? null : get.result;
            if (!live() || (result !== null && !valid(result))) return tx.abort();
            if (!change) return;
            if (result !== change.before) { result = false; return; }
            store.put(change.after,key);
            const check = store.get(key);
            check.onsuccess = () => {
                if (!live() || check.result !== change.after) return tx.abort();
                result = check.result;
            };
        };
        tx.oncomplete = () => resolve(result);
        tx.onabort = () => reject(Error('STORAGE_FAILED'));
    });
}

// One discovery registry per verified document. Provider labels are self-reported.
function appWallet(live, notify) {
    const providers = new Map();
    let selected, active, network, busy = false, revision = 0, conflict = false;
    const capable = p => p?.isMetaMask === true && !p.isWalletConnect &&
        ['request','on','removeListener'].every(key => typeof p[key] === 'function');
    function announce(event) {
        const {provider, info} = event.detail ?? {};
        if (!capable(provider) || info?.rdns !== 'io.metamask' ||
            !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(info.uuid)) return;
        const key = info.uuid.toLowerCase();
        if (providers.has(key) && providers.get(key) !== provider) conflict = true;
        else if (providers.size < 16) providers.set(key,provider);
        if (selected && candidate() !== selected) reset();
    }
    function candidate() {
        if (conflict || window.__weeb3_wc_state?.provider) return null;
        const choices = [...new Set(providers.values())];
        if (choices.length) return choices.length === 1 ? choices[0] : null;
        const legacy = window.ethereum;
        return capable(legacy) && !legacy.providers?.length ? legacy : null;
    }
    const changed = () => reset();
    function reset(notifyChange = true) {
        revision++;
        const old = selected;
        selected = active = network = undefined;
        if (old) for (const event of ['accountsChanged','chainChanged','disconnect']) {
            try { old.removeListener(event,changed); } catch { conflict = true; }
        }
        if (old && live() && notifyChange) notify();
    }
    window.addEventListener('eip6963:announceProvider',announce);
    function detect() {
        window.dispatchEvent(new Event('eip6963:requestProvider'));
        return {available:!!candidate(),ambiguous:conflict || new Set(providers.values()).size > 1};
    }
    async function connect(target = '0x27d8') {
        if (busy || selected || !live() || !navigator.userActivation.isActive || document.hidden)
            return {error:'GESTURE_REQUIRED'};
        if (!detect().available) return {error:'UNAVAILABLE'};
        const provider = candidate();
        busy = true;
        const version = ++revision;
        const current = () => live() && version === revision && provider === candidate();
        try {
            const result = await window.weeb3ConnectInjectedApp(provider,current,Number(target));
            if (!current() || result.via !== 'injected' || result.chainId !== target)
                throw Error('CONTEXT_CHANGED');
            const address = Array.isArray(result.accounts) && result.accounts[0];
            if (typeof address !== 'string' || !/^0x[0-9a-f]{40}$/i.test(address) || /^0x0{40}$/i.test(address))
                throw Error('CONTEXT_CHANGED');
            selected = provider;
            for (const event of ['accountsChanged','chainChanged','disconnect']) provider.on(event,changed);
            const accounts = await provider.request({method:'eth_accounts'});
            const chain = await provider.request({method:'eth_chainId'});
            if (!current() || !Array.isArray(accounts) || accounts[0]?.toLowerCase() !== address.toLowerCase()
                || chain?.toLowerCase() !== target) throw Error('CONTEXT_CHANGED');
            active = address;
            network = target;
            return {account:active,chainId:network};
        } catch (e) {
            reset();
            return {error:e?.code === 4001 ? 'DECLINED' : e?.code === 4902 ? 'ADD_CHIADO' : 'RECHECK'};
        } finally { busy = false; }
    }
    function verified(voter) {
        if (!live() || document.hidden || !active || active.toLowerCase() !== voter ||
            !selected || selected !== candidate()) throw Error('CONTEXT_CHANGED');
        return selected;
    }
    async function verify(voter) {
        const provider = verified(voter), version = revision, expected = network;
        const accounts = await provider.request({method:'eth_accounts'});
        const chain = await provider.request({method:'eth_chainId'});
        if (version !== revision || provider !== verified(voter) || chain?.toLowerCase() !== expected ||
            !Array.isArray(accounts) || accounts[0]?.toLowerCase() !== voter) {
            if (version === revision) reset();
            throw Error('CONTEXT_CHANGED');
        }
    }
    return {detect,connect,reset,verify,verified,account:()=>active,chain:()=>network,check:()=>{if(active && candidate() !== selected) reset();},
        dispose(){window.removeEventListener('eip6963:announceProvider',announce);reset();}};
}

// Pinned Chiado release and the existing-work deployments bundled by Moderator.
const currentModeration = '0xfc4033d802c21123b7227d65ff479fddd8605c09';
const testToken = '0xf6edbdb55c58f3fb2a4346bea561af3526119dca';
const registries = new Map([
    [currentModeration,'0x846069a23ed1d36703ddffbea210a930548bd36c'],
    ['0x8e9a95205f038eef6d8e817c5b8780f8a7b7a69b','0xf6da05e8ed7340164a2e4ea78089df0c17478be8'],
    ['0x1fc3c373bb6575e92118095746ee4dde9f653d40','0xddf50f669327b3e4e3981cf12ee77778f00ad1d3'],
    ['0x006392a3f365c3ed4b2ab39897c6de9e2346cdc8','0x82b6eb1e424bd845af0118f574cf0fbe022a72ca'],
    ['0x7969b0941d2f41181b85211d95150c3b2501be50','0x48e73d412c7c8a0266ee5a68a1f5b5a1ab4170c4']
]);
const caseOnly = new Set(['closeCommitA(uint256)','closeCommitB(uint256)','closeReveal(uint256)',
    'draw(uint256)','cacheOutcome(uint256)','closeChallenge(uint256)','withdrawRefund(uint256)']);

function approvedTransaction({tx,contract},row,digest) {
    const stakes = registries.get(contract);
    const requireMatch = ok => { if (!ok) throw Error('REQUEST_TRANSACTION_MISMATCH'); };
    requireMatch(stakes && row.contract === contract && row.chain === 10200 &&
        Object.keys(tx).sort().join() === 'chainId,data,from,nonce,to,value' &&
        tx.chainId === '0x27d8' && tx.value === '0x0' && tx.from === row.voter && tx.to === row.to &&
        Number.isSafeInteger(row.nonce) && row.nonce >= 0 && tx.nonce === '0x'+row.nonce.toString(16) &&
        typeof tx.data === 'string' && /^0x[0-9a-f]{8}([0-9a-f]{64}){0,3}$/.test(tx.data) &&
        digest(tx.data) === row.digest);
    const word = n => BigInt(n).toString(16).padStart(64,'0');
    const signature = (sig,count) => requireMatch(tx.data.length === 10+64*count &&
        tx.data.slice(0,10) === digest(sig).slice(0,10));
    const arg = i => tx.data.slice(10+64*i,74+64*i);
    const uint = i => BigInt('0x'+arg(i));
    const current = contract === currentModeration;
    if (row.case_id === null) {
        if (row.action === 'approveStake') {
            signature('approve(address,uint256)',2);
            requireMatch(current && tx.to === testToken && arg(0) === word(stakes) && uint(1) === 100000000000000000n);
        } else {
            requireMatch(tx.to === stakes && (row.action === 'withdraw' || (current && row.action === 'stake')));
            signature(row.action+'()',0);
        }
    } else {
        requireMatch(tx.to === contract && /^[1-9][0-9]{0,77}$/.test(row.case_id) && arg(0) === word(row.case_id));
        switch (row.action) {
            case 'commit':
                if (current) {
                    signature('commit(uint256,uint8,bytes32)',3);
                    requireMatch(uint(1)<=2n && uint(2)!==0n);
                } else {
                    signature('commit(uint256,bytes32)',2);
                    requireMatch(uint(1)!==0n);
                }
                break;
            case 'reveal':
                signature('reveal(uint256,uint8,bytes32)',3);
                requireMatch([1n,2n].includes(uint(1)));
                break;
            case 'challenge(uint256,uint8,uint8)':
                signature(row.action,3);
                requireMatch(uint(1)<=1n && [1n,2n].includes(uint(2)));
                break;
            case 'claim(uint256,address)':
                signature(row.action,2);
                requireMatch(arg(1)===word(row.voter));
                break;
            case 'expireOutcome(uint256,uint8,uint40)':
                signature(row.action,3);
                requireMatch(uint(1)<=2n && uint(2)>0n && uint(2)<(1n<<40n));
                break;
            default:
                requireMatch(caseOnly.has(row.action));
                signature(row.action,1);
        }
    }
    return {chainId:'0x27d8',from:row.voter,to:row.to,data:tx.data,nonce:tx.nonce,value:'0x0'};
}

async function dispatchPayment(provider,tx) {
    try {
        const hash = await provider.request({method:'eth_sendTransaction',params:[tx]});
        if (typeof hash !== 'string' || !/^0x[0-9a-f]{64}$/i.test(hash) || BigInt(hash) === 0n)
            throw Error('INVALID_HASH');
        return {hash:hash.toLowerCase()};
    } catch (error) {
        if (error?.code !== 4001) throw Error('REQUEST_UNRESOLVED');
        return {rejected:true};
    }
}

// The frame never receives storage keys, a database handle or named lock access.
// Use the same nonwaiting Web Lock as standalone Moderator. A lease belongs
// to one live port and one verified account, and dies with that session.
function requestJournal(account, live, changed, revoke) {
    const name = 'swarm-moderator-requests-v1';
    let keys = new Map(), lease;
    function snapshot() {
        if (!live() || !account() || !keys.size) throw Error('CONTEXT_CHANGED');
        return Array.from(keys, ([contract,key]) => {
            const raw = localStorage.getItem(key);
            if (raw !== null && raw.length > 2097152) throw Error('REQUEST_HISTORY_INVALID');
            return [contract,raw];
        });
    }
    function onStorage(event) {
        if (!keys.size || (event.key && ![...keys.values()].includes(event.key))) return;
        if (!event.key || event.newValue === null) return revoke();
        try { changed(snapshot()); } catch { revoke(); }
    }
    window.addEventListener('storage',onStorage);
    function reset() {
        keys.clear();
        lease?.release();
        lease = undefined;
    }
    async function acquire(consent) {
        const voter = account(), context = keys;
        if (!voter || !live() || !keys.size || !navigator.locks) throw Error('REQUEST_COORDINATION_UNAVAILABLE');
        if (lease) return null;
        return new Promise((resolve,reject) => {
            const finished = navigator.locks.request(name,{ifAvailable:true},async lock => {
                if (!lock) return resolve(null);
                if (!live() || account() !== voter || context !== keys || lease) throw Error('CONTEXT_CHANGED');
                const rows = snapshot(), token = crypto.randomUUID();
                let release;
                const done = new Promise(end => { release = end; });
                lease = {token, release, voter, finished, consent};
                const timeout = setTimeout(() => { if (lease?.token === token) revoke(); }, 180000);
                resolve({token,rows});
                try { await done; } finally { clearTimeout(timeout); }
            });
            finished.catch(reject);
        });
    }
    return {
        open(contracts) {
            const voter = account();
            if (!voter || keys.size || !Array.isArray(contracts) || !contracts.length || contracts.length > 32 ||
                !contracts.every(c => typeof c === 'string' && /^0x[0-9a-f]{40}$/.test(c))) throw Error('INVALID_SCOPE');
            keys = new Map(contracts.map(c => [c,'weeb3:moderator-requests-v1:10200:'+c+':'+voter.toLowerCase()]));
            return snapshot();
        },
        acquire,
        async check(m,wallet) {
            const owner = lease;
            if (!owner?.consent || owner.token !== m.token || owner.voter.toLowerCase() !== m.voter ||
                owner.checked || owner.used) throw Error('MISSING_CONFIRMATION');
            await wallet.verify(m.voter);
            if (owner !== lease) throw Error('CONTEXT_CHANGED');
            owner.checked = true;
            return true;
        },
        async submit(m,wallet,digest) {
            const owner = lease;
            if (!owner?.checked || owner.used || owner.token !== m.token || !owner.intent ||
                owner.intent.contract !== m.contract) throw Error('INVALID_REQUEST');
            owner.used = true;
            const {key,raw,row} = owner.intent;
            let provider,tx;
            // Only this pre-dispatch block can certify that MetaMask was never called.
            // No awaited operation between admission and MetaMask. Never log calldata.
            try {
                provider = wallet.verified(row.voter);
                tx = approvedTransaction(m,row,digest);
                if (localStorage.getItem(key) !== raw) throw Error('REQUEST_HISTORY_CONFLICT');
                const now = Date.now();
                if (!Number.isSafeInteger(m.sentAt) || now < m.sentAt || now - m.sentAt > 2000 ||
                    (row.action === 'reveal' ? !Number.isSafeInteger(m.until) || m.until <= now : m.until !== 0))
                    throw Error('STALE_REQUEST');
            } catch { return {notSent:true}; }
            const result = await dispatchPayment(provider,tx);
            // A late wallet response still belongs to the original durable row.
            // Never overwrite a different or already reconciled request.
            const persist = () => {
                if (localStorage.getItem(key) !== raw) return;
                const next = result.rejected ? {...row,settled:true,rejected:true} : {...row,hash:result.hash};
                const tail = JSON.stringify(row)+']';
                if (!raw.endsWith(tail)) throw Error('REQUEST_HISTORY_CONFLICT');
                const updated = raw.slice(0,-tail.length)+JSON.stringify(next)+']';
                localStorage.setItem(key,updated);
                if (localStorage.getItem(key) !== updated) throw Error('REQUEST_STORAGE_FAILED');
                owner.ack = updated;
            };
            try {
                if (owner === lease) persist();
                else await navigator.locks.request(name,persist);
            } catch { /* Rust can still save a returned hash. Otherwise the unresolved intent remains. */ }
            return result;
        },
        async finish(m) {
            if (!lease || lease.token !== m.token || lease.voter !== account() || !live()) throw Error('CONTEXT_CHANGED');
            if (m.op === 'journalRelease') {
                const {finished} = lease;
                lease.release();
                lease = undefined;
                await finished;
                return true;
            }
            const key = keys.get(m.contract);
            if (key && lease.ack && lease.intent.key === key && m.before === lease.intent.raw &&
                m.after === lease.ack && localStorage.getItem(key) === lease.ack) return true;
            if (!key || typeof m.after !== 'string' || m.after.length > 2097152 ||
                localStorage.getItem(key) !== m.before) throw Error('REQUEST_HISTORY_CONFLICT');
            // Keep integers in the original Rust serialization, including u64 nonces.
            const rows = JSON.parse(m.after);
            if (!Array.isArray(rows) || rows.length > 2000 || rows.some(row =>
                row.chain !== 10200 || row.contract !== m.contract || row.voter !== account().toLowerCase() ||
                Object.keys(row).some(k => !['version','chain','contract','voter','to','action','case_id','digest','nonce','after_block','hash','settled','resolved_hash','outcome','rejected','not_sent'].includes(k))))
                throw Error('REQUEST_HISTORY_INVALID');
            localStorage.setItem(key,m.after);
            if (localStorage.getItem(key) !== m.after) throw Error('REQUEST_STORAGE_FAILED');
            if (lease.checked && !lease.used && !lease.intent) {
                const before = JSON.parse(m.before ?? '[]'), row = rows.at(-1);
                if (before.length === 2000) before.shift();
                if (row && !row.settled && !row.hash && row.version === 1 &&
                    !before.some(r=>!r.settled) && JSON.stringify([...before,row]) === m.after)
                    lease.intent = {contract:m.contract,key,raw:m.after,row};
            }
            return true;
        },
        reset,
        dispose() { reset();window.removeEventListener('storage',onStorage); }
    };
}

// Publisher-only persistence. Never accept a database name or a wallet method.
const chiado = '0x27d8', sepolia = '0xaa36a7';
const sbzz = '0x543ddb01ba47acb11de34891cd86b675f04840db';
const stampContract = '0xcdfdc3752caaa826fe62531e0000c40546ec56a6';
function requirePayment(ok) {
    if (!ok) throw Error('PAYMENT_MISMATCH');
}
function encodePayment(digest,signature,...args) {
    return digest(signature).slice(0,10)+args.map(value=>{
        const n=BigInt(value);
        requirePayment(n>=0n && n<1n<<256n);
        return n.toString(16).padStart(64,'0');
    }).join('');
}
function publishingCall(row,action,from,digest) {
    const contract=row.contract.toLowerCase(), to=row.to.toLowerCase();
    requirePayment(row.publisher===from && row.chainId===10200 && row.action===action &&
        row.state==='requesting' && row.hash===null && row.requestId && row.anchor &&
        (contract===currentModeration || (action==='refund' && registries.has(contract))));
    const i=row.intent;
    let data;
    if (action==='approve') {
        requirePayment(to===testToken && /^0x[0-9a-f]{136}$/.test(row.data));
        const fee=BigInt('0x'+row.data.slice(-64));
        requirePayment(fee>0n && fee<1n<<128n);
        data=encodePayment(digest,'approve(address,uint256)',contract,fee);
    } else {
        requirePayment(to===contract);
        if (action==='refund') {
            requirePayment(BigInt(row.caseId)>0n);
            data=encodePayment(digest,'withdrawRefund(uint256)',row.caseId);
        } else {
            requirePayment(BigInt(i.fee)<1n<<128n);
            if (action==='submit') {
                requirePayment(Array.isArray(i.topics) && i.topics.length>=1 && i.topics.length<=5 &&
                    new Set(i.topics).size===i.topics.length);
                data=encodePayment(digest,'submit(bytes32,bytes32,bytes32[],uint256)',
                    i.contentHash,i.metaHash,128,i.fee,i.topics.length,...i.topics);
            } else {
                requirePayment(action==='remove' && /^0x[0-9a-f]{40}$/i.test(i.targetModeration) &&
                    BigInt(i.targetCaseId)>0n);
                data=encodePayment(digest,'submitRemoval(address,uint256,uint256)',i.targetModeration,i.targetCaseId,i.fee);
            }
        }
    }
    requirePayment(data===row.data.toLowerCase());
    return {chainId:chiado,from,to,data,value:'0x0'};
}
function storageCall(intent,consent,digest) {
    const {payer:from,nonce,kind,owner,initial,total,batch,salt,created}=intent;
    requirePayment(from===consent.from && /^0x[0-9a-f]{1,16}$/.test(nonce));
    if (consent.action==='cancel') {
        requirePayment(intent.cancel===true && consent.cancel===kind+':'+nonce);
        return {chainId:sepolia,from,to:from,data:'0x',value:'0x0',nonce};
    }
    requirePayment(consent.action==='pay' && intent.cancel===false && Number.isSafeInteger(created) &&
        created<=Date.now() && Date.now()-created<=60000 && BigInt(initial)>0n &&
        BigInt(total)===(BigInt(initial)<<18n) && BigInt(total)<1n<<256n);
    let data;
    if (kind==='approve') {
        data=encodePayment(digest,'approve(address,uint256)',stampContract,total);
    } else if (kind==='create') {
        requirePayment(/^0x[0-9a-f]{40}$/.test(owner) && BigInt(owner)>0n && hex(salt,64));
        data=encodePayment(digest,'createBatch(address,uint256,uint8,uint8,bytes32,bool)',
            owner,initial,18,16,'0x'+salt,1);
    } else {
        requirePayment(kind==='topup' && /^0x[0-9a-f]{64}$/.test(batch));
        data=encodePayment(digest,'topUp(bytes32,uint256)',batch,initial);
    }
    return {chainId:sepolia,from,to:kind==='approve'?sbzz:stampContract,data,value:'0x0',nonce};
}
function publisherStore(db, live, wallet, digest, push) {
    const draft = 'swarm-publisher-authoring-v1', upload = 'swarm-publisher-upload-resume-v1';
    const history = 'swarm-publisher-history-v2', postage = 'swarm-publisher-postage-v1';
    const leases = new Map();
    let ids = [], armed, sending = false, epoch = 0;
    let fileConsent;
    const read = key => access(db,live,null,key,value => typeof value === 'string');
    async function open() {
        // A nonextractable, origin-bound key protects autosaved text at rest.
        const fresh = await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
        const key = await new Promise((resolve,reject) => {
            const tx = db.transaction('private','readwrite',{durability:'strict'});
            const store = tx.objectStore('private'), get = store.get('draft-key');
            get.onsuccess = () => { if (!get.result) store.put(fresh,'draft-key'); };
            tx.oncomplete = () => resolve(get.result ?? fresh);
            tx.onabort = () => reject(Error('DRAFT_KEY_FAILED'));
        });
        return {key, draft:await read(draft),upload:await read(upload)};
    }
    async function snapshot() {
        const voter = wallet.account()?.toLowerCase();
        if (!voter || wallet.chain() !== '0x27d8' || !ids.length) throw Error('CHIADO_REQUIRED');
        const rows = await Promise.all(ids.map(async key => [key,await read(key)]));
        if (!live() || wallet.account()?.toLowerCase() !== voter || wallet.chain() !== '0x27d8') throw Error('CONTEXT_CHANGED');
        return rows;
    }
    function release(name) {
        const lease = leases.get(name);
        if (!lease) return;
        leases.delete(name);
        clearTimeout(lease.timer);
        lease.done();
        return lease.finished;
    }
    // Keep a slow upload serialized while it makes progress. This does not
    // extend the separate authorization to open a wallet prompt.
    function renew(name) {
        const lease=leases.get(name);
        if (!lease) return;
        clearTimeout(lease.timer);
        lease.timer=setTimeout(()=>release(name),180000);
    }
    function startUpload(lease,plan) {
        const payment=leases.get(history)?.consent;
        const metadata=payment && ['approve','submit'].includes(payment.action) &&
            !payment.uploaded && payment.epoch===epoch && Date.now()<payment.expires;
        if (!push || (!metadata && !(fileConsent>Date.now())) ||
            !/^0x[0-9a-f]{64}$/.test(plan.batch) || !Array.isArray(plan.chunks) ||
            plan.chunks.length<1 || plan.chunks.length>65 || lease.upload) throw Error('INVALID_UPLOAD');
        if (metadata) payment.uploaded=true;
        fileConsent=undefined;
        const chunks=new Map();
        for (const [address,index,time] of plan.chunks) {
            if (!/^0x[0-9a-f]{64}$/.test(address) || chunks.has(address) ||
                !hex(index,16) || !hex(time,16)) throw Error('INVALID_CHUNK');
            chunks.set(address,plan.batch.slice(2)+index+time);
        }
        lease.upload={chunks,epoch,metadata,busy:false};
        renew(postage);
    }
    async function acquire(name) {
        if (![history,postage].includes(name) || !navigator.locks) throw Error('INVALID_LOCK');
        const consent=armed?.name===name ? armed : undefined;
        if (consent) armed=undefined;
        const context = ids;
        return new Promise((resolve,reject) => {
            const finished = navigator.locks.request(name,{ifAvailable:true}, async lock => {
                if (!lock) return resolve(null);
                const rows = name === history ? await snapshot() : null;
                if (!live() || (name === history && context !== ids)) throw Error('CONTEXT_CHANGED');
                const token = crypto.randomUUID();
                await new Promise(done => {
                    const timer = setTimeout(() => release(name),180000);
                    leases.set(name,{token,done,timer,finished,consent});
                    resolve({token,rows});
                });
            });
            finished.catch(reject);
        });
    }
    const reset = () => {
        epoch++;
        fileConsent=undefined;
        ids = [];
        armed=undefined;
        for (const lease of leases.values()) lease.consent=undefined;
        release(history);
    };
    return {open,reset,dispose(){reset();release(postage);},async handle(m) {
        if (push && m.op==='publisherUploadArm' && navigator.userActivation.isActive && !document.hidden) {
            fileConsent=Date.now()+60000;
            return true;
        }
        if (digest && m.op==='publisherArm') {
            armed=undefined;
            const chain=wallet.chain(), from=wallet.account()?.toLowerCase();
            const storage=chain===sepolia;
            requirePayment(!sending && from && navigator.userActivation.isActive && !document.hidden &&
                (storage || chain===chiado) && (storage ? ['pay','cancel'] :
                    ['approve','submit','remove','refund']).includes(m.action));
            armed={epoch,name:storage?postage:history,action:m.action,from,chain,expires:Date.now()+180000};
            return true;
        }
        if (m.op === 'publisherHistory') {
            if (!Array.isArray(m.contracts) || !m.contracts.length || m.contracts.length > 32 ||
                !m.contracts.every(c=>/^0x[0-9a-f]{40}$/.test(c))) throw Error('INVALID_HISTORY_SCOPE');
            const voter = wallet.account()?.toLowerCase();
            if (!voter || wallet.chain() !== '0x27d8') throw Error('CHIADO_REQUIRED');
            ids = m.contracts.map(c=>'swarm-publisher-last-10200-'+c+'-'+voter+'-history');
            return snapshot();
        }
        if (m.op === 'publisherAcquire') return acquire(m.name);
        if (m.op === 'publisherVault') return read(postage);
        const authoring = m.key === draft || m.key === upload;
        const name = m.key === postage ? postage : history;
        const owns = () => live() && !!m.token && leases.get(m.name)?.token === m.token;
        const lease=leases.get(m.name), consent=lease?.consent;
        if (push && m.op==='publisherPush') {
            const plan=lease?.upload;
            if (!owns() || m.name!==postage || !plan || plan.epoch!==epoch || plan.busy ||
                !(m.data instanceof Uint8Array) || m.data.length<8 || m.data.length>4104 ||
                !(m.stamp instanceof Uint8Array) || m.stamp.length!==113 ||
                plan.chunks.get(m.address)!==Array.from(m.stamp.subarray(0,48),b=>b.toString(16).padStart(2,'0')).join(''))
                throw Error('INVALID_STAMPED_CHUNK');
            plan.busy=true;
            plan.chunks.delete(m.address);
            renew(postage);
            if (plan.metadata) renew(history);
            const ok=await push(m.address.slice(2),m.data,m.stamp);
            if (!ok || !owns() || plan.epoch!==epoch) return false;
            plan.busy=false;
            renew(postage);
            if (plan.metadata) renew(history);
            return true;
        }
        const authorized=()=>digest && consent && consent.epoch===epoch && owns() && lease.consent===consent &&
            consent.chain===wallet.chain() && consent.from===wallet.account()?.toLowerCase() &&
            Date.now()<consent.expires && !document.hidden;
        if (m.op==='publisherCancelConsent') {
            requirePayment(authorized() && consent.action==='cancel' && m.payer===consent.from &&
                ['approve','create','topup'].includes(m.kind) && /^0x[0-9a-f]{1,16}$/.test(m.nonce));
            if (!window.confirm(`Replace the ${m.kind} transaction at nonce ${BigInt(m.nonce)} for ${m.payer}? This sends 0 ETH to the same account and costs Sepolia gas. The original payment may still complete.`)) return false;
            consent.cancel=m.kind+':'+m.nonce;
            return true;
        }
        if (m.op==='publisherSend') {
            if (!authorized() || sending || lease.used || !lease.saved) return {notSent:true};
            lease.used=true;
            sending=true;
            try {
                let tx, provider;
                try {
                    const {key,raw,row,intent}=lease.saved;
                    requirePayment(await read(key)===raw);
                    await wallet.verify(consent.from);
                    requirePayment(authorized() && lease.saved.raw===raw);
                    tx=m.name===history ? publishingCall(row,consent.action,consent.from,digest)
                        : storageCall(intent,consent,digest);
                    requirePayment(Object.keys(tx).length===Object.keys(m.tx).length &&
                        Object.entries(tx).every(([k,v])=>m.tx[k]===v));
                    provider=wallet.verified(consent.from);
                } catch { return {notSent:true}; }
                // From here on, only an explicit wallet rejection proves non-dispatch.
                return await dispatchPayment(provider,tx);
            } finally { sending=false; }
        }
        if (m.op === 'publisherConfirmDecline' && m.name === history && owns() && !document.hidden) {
            return window.confirm('Check the original wallet activity first. This imported approval may still have been sent. A delayed approval could change the allowance. Continue despite that uncertainty? This sends nothing and cannot clear a locally uncertain payment.');
        }
        if (m.op === 'publisherRelease' && owns()) {await release(m.name);return true;}
        if (m.op !== 'publisherSave' || typeof m.after !== 'string' ||
            !(m.before === null || typeof m.before === 'string')) throw Error('INVALID_WRITE');
        if (authoring) {
            if (m.after.length > 1500000 || !/^[0-9a-f]{24}:[0-9a-f]+$/.test(m.after)) throw Error('INVALID_DRAFT');
        } else {
            if (m.name !== name || !owns()) throw Error('LOCK_REQUIRED');
            if (name === history) {
                if (!ids.includes(m.key) || m.after.length > 5*1024*1024) throw Error('INVALID_SCOPE');
            } else {
                if (m.after.length > 16*1024*1024+1024) throw Error('INVALID_VAULT');
                const e = JSON.parse(m.after);
                if (Object.keys(e).sort().join() !== 'ciphertext,iterations,iv,salt,version' || e.version !== 1 ||
                    e.iterations !== 600000 || !hex(e.iv,24) || !hex(e.salt,32) ||
                    typeof e.ciphertext !== 'string' || !/^[0-9a-f]{32,}$/.test(e.ciphertext)) throw Error('INVALID_VAULT');
            }
        }
        const saved=await access(db,authoring ? live : owns,m,m.key,v=>typeof v==='string') === m.after;
        if (saved && m.key===postage && m.intent?.upload===true && owns() && m.before!==m.after) {
            startUpload(lease,m.intent);
            return true;
        }
        if (saved && !authoring && authorized() && !lease.used && m.before!==m.after) {
            if (name===history) {
                const before=JSON.parse(m.before ?? '[]'), rows=before.records ?? before;
                const after=JSON.parse(m.after).records, row=after.at(-1);
                if (row?.state==='requesting' && after.length===rows.length+1 &&
                    !rows.some(r=>r.requestId===row.requestId) &&
                    m.key==='swarm-publisher-last-10200-'+row.contract.toLowerCase()+'-'+consent.from+'-history')
                    lease.saved={key:m.key,raw:m.after,row};
            } else if (m.intent) {
                lease.saved={key:m.key,raw:m.after,intent:m.intent};
            }
        }
        return saved;
    }};
}

export function attachModerator(frame, html, guidelines, read, current, journalEnabled, digest, publisher, push) {
    if (publisher && journalEnabled) throw Error('INVALID_CAPABILITIES');
    if (push && (!publisher || !digest)) throw Error('INVALID_CAPABILITIES');
    const scope = push ? 'weeb3:publisher:uploads-v1' :
        publisher ? (digest?'weeb3:publisher:payments-v1':'weeb3:publisher:read-v1') : 'weeb3:moderator:read-v1';
    if (window !== top || !isSecureContext || location.origin !== 'https://localhost:8080')
        throw Error('Dedicated local Weeb-3 shell required');
    const ticket = crypto.randomUUID();
    const {port1, port2} = new MessageChannel();
    let closed = false, granted = false, database, wallet, outstanding = 0, last = 0;
    const live = () => !closed && frame.isConnected && current();
    let journal, publishing;
    function stop() {
        if (closed) return;
        closed = true;
        clearInterval(watch);
        wallet?.dispose();
        journal?.dispose();
        publishing?.dispose();
        database?.close();
        port1.postMessage({revoked:true});
        port1.close();
        if (frame.isConnected) frame.remove();
        frame.removeEventListener('load',onLoad);
        window.removeEventListener('pagehide',stop);
    }
    const watch = setInterval(() => { if (!live()) stop(); else wallet?.check(); },500);
    window.addEventListener('pagehide',stop);
    let launched = false;
    function onLoad() {
        if (launched || !live()) return stop();
        launched = true;
        // Opaque recipients require '*'. The one-use ticket stays inside the
        // pinned document. A navigated recipient cannot authorize this port.
        frame.contentWindow.postMessage(scope,'*',[port2]);
    }
    frame.addEventListener('load',onLoad);
    port1.onmessage = async ({data:m}) => {
        if (!live() || !Number.isSafeInteger(m?.id) || m.id <= last || outstanding >= 8) return stop();
        last = m.id;
        outstanding++;
        try {
            let result;
            if (!granted && m.op === 'open' && m.ticket === ticket && m.id === 1) {
                database = await openStore(publisher);
                if (!live()) { database.close(); return; }
                const envelope = publisher ? null : await access(database,live);
                wallet = appWallet(live, () => {
                    journal?.reset();
                    publishing?.reset();
                    port1.postMessage({walletChanged:true});
                });
                if (journalEnabled) journal = requestJournal(() => wallet.account(),live,
                    rows => port1.postMessage({journalChanged:rows, voter:wallet.account()}),
                    () => wallet.reset());
                result = {scope, network:10, challenge:m.challenge, envelope, guidelines,
                    capabilities:['moderator.vault.cas-v1','swarm.raw.verified-v1']};
                if (journal) result.capabilities.push('moderator.journal-v1');
                if (digest) result.capabilities.push('moderator.chiado-actions-v1');
                if (publisher) {
                    publishing = publisherStore(database,live,wallet,digest,push);
                    result.capabilities = ['publisher.storage-v1','swarm.raw.verified-v1'];
                    if (digest) result.capabilities.push('publisher.payments-v1');
                    if (push) result.capabilities.push('publisher.stamped-push-v1');
                    result.authoring = await publishing.open();
                }
                granted = true;
            } else if (granted && publisher && m.op === 'publisherConnect' &&
                ['0x27d8','0xaa36a7'].includes(m.chainId) && Object.keys(m).length === 3) {
                if (!navigator.userActivation.isActive || document.hidden) throw Error('GESTURE_REQUIRED');
                publishing.reset();
                wallet.reset(false);
                result = await wallet.connect(m.chainId);
            } else if (granted && publisher && m.op === 'publisherAccount') {
                const account = wallet.account(), chainId = wallet.chain();
                await wallet.verify(account.toLowerCase());
                result = {account,chainId};
            } else if (granted && publisher && m.op !== 'read') {
                result = await publishing.handle(m);
            } else if (granted && m.op === 'detectMetaMask' && Object.keys(m).length === 2) {
                result = wallet.detect();
            } else if (granted && m.op === 'connectChiado' && Object.keys(m).length === 3 && m.chainId === '0x27d8') {
                result = await wallet.connect();
            } else if (granted && m.op === 'disconnectModerator' && Object.keys(m).length === 2) {
                journal?.reset();
                wallet.reset(false);
                result = true;
            } else if (granted && journal && m.op === 'journalOpen' && Object.keys(m).length === 3) {
                result = journal.open(m.contracts);
            } else if (granted && journal && m.op === 'journalAcquire' && Object.keys(m).length === (digest ? 3 : 2)) {
                result = await journal.acquire(!!digest && m.consent === true && navigator.userActivation.isActive && !document.hidden);
            } else if (granted && digest && m.op === 'checkChiado' && Object.keys(m).length === 4) {
                result = await journal.check(m,wallet);
            } else if (granted && digest && m.op === 'submitModerator' && Object.keys(m).length === 7) {
                result = await journal.submit(m,wallet,digest);
            } else if (granted && journal && (m.op === 'journalRelease' || m.op === 'journalSave')) {
                result = await journal.finish(m);
            } else if (granted && m.op === 'store' && sealed(m.after)) {
                result = await access(database,live,m);
            } else if (granted && m.op === 'read' && hex(m.ref,64)) {
                result = await read(m.ref);
                if (!(result instanceof Uint8Array) || !result.length || result.length > 262144)
                    throw Error('RESOURCE_READ_FAILED');
            } else return stop();
            if (live()) port1.postMessage({id:m.id,result});
        } catch {
            if (live()) port1.postMessage({id:m.id,error:true});
        } finally { outstanding--; }
    };
    frame.srcdoc = html.replace(publisher ? 'PUBLISHER_SESSION_TICKET' : 'MODERATOR_SESSION_TICKET', ticket);
}
