#!/usr/bin/osascript -l JavaScript
// Generate an imessaged hardware key from this Mac.
//
//   osascript -l JavaScript mac-hardware-key.js            prints the key
//   osascript -l JavaScript mac-hardware-key.js --check    prints what was read, masked, and no key
//
// Run it once on a Mac you own (Intel or Apple Silicon, any user account,
// nothing to install). The key is this Mac's hardware identity: its model,
// serial number, UUIDs, ethernet address, and the encrypted copies of them
// that macOS keeps for Apple's services. imessaged presents that identity
// when it registers with iMessage, the same way this Mac would.
//
// THE KEY IS A CREDENTIAL FOR THIS MAC. Do not post it or share it. Apple
// blocks Macs whose identity is used by many accounts.
ObjC.import('Foundation');
ObjC.import('IOKit');
ObjC.import('CoreFoundation');

const NVRAM = '4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14';
const ENCRYPTED = {
    platform_serial_number_enc: 'Gq3489ugfi',
    platform_uuid_enc: 'Fyp98tpgj',
    root_disk_uuid_enc: 'kbjfrfpoJU',
    rom_enc: 'oycqAZloTNDm',
    mlb_enc: 'abKPld1EcMni',
};

const app = Application.currentApplication();
app.includeStandardAdditions = true;

function sh(command) {
    try {
        return app.doShellScript(command).trim();
    } catch (e) {
        return '';
    }
}

// One registry property as an NSData or NSString (or null).
function property(path, key) {
    const entry = $.IORegistryEntryFromPath(0, path);
    if (!entry) return null;
    const value = $.IORegistryEntryCreateCFProperty(entry, $(key), null, 0);
    $.IOObjectRelease(entry);
    if (!value) return null;
    const object = $.CFBridgingRelease(value);
    return object && !object.isNil() ? object : null;
}

function isData(object) {
    return object.isKindOfClass($.NSData);
}

// Property as base64 of its bytes. A string property is taken as UTF-8.
function bytes(path, key) {
    const object = property(path, key);
    if (!object) return '';
    const data = isData(object) ? object : object.dataUsingEncoding($.NSUTF8StringEncoding);
    return ObjC.unwrap(data.base64EncodedStringWithOptions(0));
}

// Property as text. Device-tree strings are NUL-terminated byte strings.
function text(path, key) {
    const object = property(path, key);
    if (!object) return '';
    let s;
    if (isData(object)) {
        const decoded = $.NSString.alloc.initWithDataEncoding(object, $.NSUTF8StringEncoding);
        s = decoded.isNil() ? '' : ObjC.unwrap(decoded);
    } else {
        s = ObjC.unwrap(object);
    }
    return String(s).replace(/\0/g, '').trim();
}

function hexOf(base64) {
    if (!base64) return '';
    const data = $.NSData.alloc.initWithBase64EncodedStringOptions(base64, 0);
    const n = data.length;
    const ptr = data.bytes;
    let out = '';
    for (let i = 0; i < n; i++) out += ('0' + ptr[i].toString(16)).slice(-2);
    return out;
}

function base64OfHex(hex) {
    return sh("printf '%s' '" + hex + "' | xxd -r -p | base64");
}

function primaryMacAddress() {
    // The controller's address, not `ifconfig`'s: Wi-Fi may show a private,
    // rotating address there.
    const dump = sh('ioreg -w0 -l -r -c IOEthernetController -d2');
    let last = '';
    for (const line of dump.split(/\r|\n/)) {
        const m = line.match(/"IOMACAddress" = <([0-9a-fA-F]{12})>/);
        if (m) last = m[1];
        if (/"IOPrimaryInterface" = Yes/.test(line) && last) return last.toLowerCase();
    }
    const fallback = sh("networksetup -listallhardwareports | awk '/Device: en0/{getline; print $3}'");
    return fallback.replace(/:/g, '').toLowerCase();
}

function collect() {
    const arm = sh('sysctl -n hw.optional.arm64') === '1';
    const key = { v: 1 };

    key.product_name = sh('sysctl -n hw.model') || text('IODeviceTree:/', 'model');
    key.platform_serial_number = text('IODeviceTree:/', 'IOPlatformSerialNumber');
    key.platform_uuid = text('IODeviceTree:/', 'IOPlatformUUID');
    key.root_disk_uuid = text('IODeviceTree:/chosen', 'boot-uuid');
    key.os_build_num = sh('sysctl -n kern.osversion');
    key.version = sh('sysctl -n kern.osproductversion');

    // Intel Macs have a "Mac-…" board id. Apple Silicon has a number, which
    // Apple's services see as "Mac-" plus its bytes in hex.
    key.board_id = text('IODeviceTree:/', 'board-id');
    if (!/^Mac-/.test(key.board_id)) {
        const raw = hexOf(bytes('IODeviceTree:/chosen', 'board-id'));
        key.board_id = raw ? 'Mac-' + raw.toUpperCase() : '';
    }

    const mac = primaryMacAddress();
    key.io_mac_address = mac.length === 12 ? base64OfHex(mac) : '';

    // ROM and MLB: firmware variables on Intel. Apple Silicon has neither, and
    // derives ROM from the chip id and takes MLB from the logic board serial.
    key.rom = bytes('IODeviceTree:/options', NVRAM + ':ROM');
    if (!key.rom && arm) {
        const chip = hexOf(bytes('IODeviceTree:/chosen', 'unique-chip-id'));
        if (chip) {
            const digest = sh("printf '%s' '" + chip + "' | xxd -r -p | shasum -a 256 | cut -c1-64");
            if (digest.length === 64) key.rom = base64OfHex(digest.slice(-12));
        }
    }
    key.mlb = text('IODeviceTree:/options', NVRAM + ':MLB') || text('IODeviceTree:/', 'mlb-serial-number') || text('IODeviceTree:/chosen', 'mlb-serial-number');

    for (const name in ENCRYPTED) key[name] = bytes('IOPower:/', ENCRYPTED[name]);

    const cfnetwork = sh('plutil -extract CFBundleVersion raw -o - /System/Library/Frameworks/CFNetwork.framework/Resources/Info.plist') || '1408.0.4';
    const darwin = sh('sysctl -n kern.osrelease') || '22.5.0';
    key.icloud_ua = 'com.apple.iCloudHelper/282 CFNetwork/' + cfnetwork + ' Darwin/' + darwin;
    key.aoskit_version = 'com.apple.AOSKit/282 (com.apple.accountsd/113)';
    key.udid = sh("system_profiler SPHardwareDataType | awk -F': ' '/Provisioning UDID/{print $2}'") || key.platform_uuid;
    return key;
}

const REQUIRED = [
    'product_name', 'platform_serial_number', 'platform_uuid', 'root_disk_uuid', 'board_id', 'os_build_num', 'version',
    'io_mac_address', 'rom', 'mlb',
    'platform_serial_number_enc', 'platform_uuid_enc', 'root_disk_uuid_enc', 'rom_enc', 'mlb_enc',
];

function mask(value) {
    const s = String(value);
    return s.length <= 4 ? '*'.repeat(s.length) : '*'.repeat(s.length - 3) + s.slice(-3);
}

function run(argv) {
    const key = collect();
    const missing = REQUIRED.filter((name) => !key[name]);

    if (argv.indexOf('--check') >= 0) {
        const lines = [];
        for (const name of REQUIRED) {
            const value = key[name];
            let shown;
            if (!value) shown = 'MISSING';
            else if (/_enc$|^rom$|^io_mac_address$/.test(name)) shown = hexOf(value).length / 2 + ' bytes';
            else if (/serial|uuid|mlb/.test(name)) shown = mask(value);
            else shown = value;
            lines.push((name + ' '.repeat(28)).slice(0, 28) + shown);
        }
        lines.push(missing.length ? 'INCOMPLETE: this Mac cannot produce a key' : 'complete: this Mac can produce a key');
        return lines.join('\n');
    }

    if (missing.length) {
        throw new Error('could not read ' + missing.join(', ') + ' from this Mac. Apple rejects an incomplete identity, so no key was made.');
    }
    const json = $.NSString.alloc.initWithUTF8String(JSON.stringify(key));
    return ObjC.unwrap(json.dataUsingEncoding($.NSUTF8StringEncoding).base64EncodedStringWithOptions(0));
}
