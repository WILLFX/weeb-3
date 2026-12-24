// Local viewer adapter for the pinned, wallet-free release. The connection
// is display-only. Never set the Rust workflow's signing state.
function mountConnection() {
    const button = document.createElement('button');
    button.type = 'button';
    const note = document.createElement('p');
    note.setAttribute('role','status');
    statusLine.replaceChildren(button,note);
    let connected = false, epoch = 0;
    const reset = message => {
        epoch++;
        connected = false;
        button.textContent = 'Connect MetaMask on Chiado';
        button.disabled = false;
        note.textContent = message;
    };
    port.addEventListener('message',({data})=>{
        if (data?.walletChanged) reset('Wallet context changed. Reconnect to verify the account and network.');
    });
    async function detect() {
        const token = ++epoch;
        button.disabled = true;
        button.textContent = 'Checking for MetaMask…';
        const info = await request('detectMetaMask',{});
        if (token !== epoch) return;
        reset('MetaMask detected. Account access only through local Weeb-3. No signing or transactions.');
        if (!info.available) {
            button.textContent = 'Check for MetaMask again';
            note.textContent = info.ambiguous ? 'Multiple providers claim MetaMask. No wallet selected.' :
                'No injected MetaMask provider detected. Open in a browser with MetaMask enabled.';
        }
        button.onclick = !info.available ? retry : connect;
    }
    const retry = event => { if (event.isTrusted) detect().catch(closeSession); };
    async function connect(event) {
        if (!event.isTrusted || button.disabled || !navigator.userActivation.isActive) return;
        const token = ++epoch;
        button.disabled = true;
        try {
            if (connected) {
                await request('disconnectModerator',{});
                reset('Disconnected from Moderator. Wallet site permissions are managed in MetaMask.');
                return;
            }
            note.textContent = 'Check MetaMask for account access and Chiado network selection.';
            const result = await request('connectChiado',{chainId:'0x27d8'});
            if (epoch !== token) return;
            if (result.chainId !== '0x27d8' || !/^0x[0-9a-f]{40}$/i.test(result.account)) {
                reset(({DECLINED:'Wallet request declined.', ADD_CHIADO:'Select Chiado (10200) in MetaMask and reconnect.',
                    UNAVAILABLE:'MetaMask is unavailable.',GESTURE_REQUIRED:'Select Connect again with the viewer visible.'})[result.error]
                    ?? 'Could not verify the account on Chiado. Reconnect.');
                return;
            }
            connected = true;
            button.textContent = 'Disconnect from Moderator';
            note.textContent = 'Connected to Chiado (10200) · '+result.account+' · No signing or transactions.';
        } catch {
            reset('Connection not confirmed. Reopen the Moderator session.');
            button.disabled = true;
        } finally {
            if (token === epoch) button.disabled = false;
        }
    }
    detect().catch(closeSession);
}
