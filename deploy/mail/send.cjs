// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const fs = require('node:fs');
const {sendVerification} = require('./verification.cjs');

// Use a protected pipe for the one-time handoff, never process arguments or logs.
async function deliver() {
    if (process.argv.length !== 3 || process.stdin.isTTY || !process.getuid) throw new Error();
    const fd = fs.openSync(process.argv[2], fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    let config;
    try {
        const stat = fs.fstatSync(fd);
        if (!stat.isFile() || stat.uid !== process.getuid() || stat.mode & 0o077 || stat.size > 65536)
            throw new Error();
        config = JSON.parse(fs.readFileSync(fd, 'utf8'));
    } finally {
        fs.closeSync(fd);
    }
    let input = '';
    for await (const chunk of process.stdin.setEncoding('utf8')) {
        input += chunk;
        if (input.length > 2048) throw new Error();
    }
    const {recipient, token} = JSON.parse(input);
    await sendVerification(config, recipient, token);
}

deliver().catch(() => {
    process.stderr.write('Verification delivery not confirmed\n');
    process.exitCode = 1;
});
