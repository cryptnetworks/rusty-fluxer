// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const {createRequire} = require('node:module');
const {resolve} = require('node:path');
const mail = createRequire(resolve(__dirname, '../../fluxer_api/pkgs/email/package.json'))('nodemailer');

// Internal single-delivery primitive. The caller owns issuance and durable state.
// Only trusted deployment configuration supplies the SMTP endpoint and app origin.
async function sendVerification(config, recipient, token) {
    const mailbox = value => typeof value === 'string' && value.length <= 254 &&
        /^[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(value);
    let transport;
    try {
        const origin = new URL(config.origin);
        const localTest = config.host === '127.0.0.1' && origin.hostname === '127.0.0.1'
            && origin.protocol === 'http:' && recipient.endsWith('.test');
        if ((!localTest && origin.protocol !== 'https:') || origin.origin !== config.origin ||
            !mailbox(recipient) || !mailbox(config.sender) ||
            typeof token !== 'string' || !/^[a-zA-Z0-9_-]{64}$/.test(token) ||
            !config.host || !Number.isInteger(config.port) || config.port < 1 || config.port > 65535 ||
            (config.auth !== undefined && !(config.auth?.user && config.auth?.pass))) {
            throw new Error();
        }
        transport = mail.createTransport({
            host: config.host, port: config.port, secure: true,
            tls: {minVersion: 'TLSv1.2', rejectUnauthorized: true, ca: config.ca},
            auth: config.auth, name: origin.hostname,
            connectionTimeout: 5000, greetingTimeout: 5000, socketTimeout: 10000,
            disableFileAccess: true, disableUrlAccess: true, logger: false, debug: false,
        });
        const result = await transport.sendMail({
            from: config.sender, to: recipient, envelope: {from: config.sender, to: [recipient]},
            subject: 'Verify your email address',
            text: 'Verify your email address:\n\n' + origin.origin + '/verify#token=' + token,
        });
        if (result.accepted.length !== 1 || result.accepted[0] !== recipient ||
            result.rejected.length || !/^250\b/.test(result.response)) throw new Error();
    } catch {
        // Upstream SMTP errors can include the address or a relay response.
        throw new Error('Verification delivery not confirmed');
    } finally {
        transport?.close();
    }
}

module.exports = {sendVerification};
