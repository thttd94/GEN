'use strict';
'require view';
'require fs';

return view.extend({
    handleSave: null, handleSaveApply: null, handleReset: null,
    render: function() {
        return E('div', {}, [
            E('h2', {}, 'Xuất tài khoản ExpressVPN'),
            E('p', {}, 'File JSON chứa tên đăng nhập, mật khẩu và key. Không bao gồm tunnel hay cấu hình gán máy.'),
            E('button', {class: 'btn cbi-button-action', click: async function() {
                const rows = JSON.parse(await fs.read('/data/vpn/express_creds.json'));
                const accounts = rows.map(r => ({user: r.user, pass: r.pass, key: r.key || ''}));
                const blob = new Blob([JSON.stringify({format: 'expressvpn-accounts-v1', accounts}, null, 2)], {type: 'application/json'});
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url; a.download = 'expressvpn-accounts.json'; a.click();
                setTimeout(() => URL.revokeObjectURL(url), 30000);
            }}, 'Tải file JSON')
        ]);
    }
});
