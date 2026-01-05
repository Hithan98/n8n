(function () {
	function notify(stage) {
		console.log('[n8n-hooks] posting ready:', stage);
		try {
			window.parent?.postMessage({ type: 'n8n:ready', stage }, '*');
		} catch (e) {
			console.error('[n8n-hooks] postMessage failed', e);
		}
	}

	window.n8nExternalHooks = {
		nodeView: { mount: [() => notify('nodeView.mount')] },
	};

	window.addEventListener('load', () => notify('window.load'));
	console.log('[n8n-hooks] loaded');
})();
