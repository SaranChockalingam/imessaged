#!/usr/bin/osascript -l JavaScript
// Print this Mac's anisette headers as one JSON object.
//
// Anisette is the device attestation Apple wants alongside an Apple Account
// sign-in. imessaged can take it from a Mac instead of an anisette server:
// set IMESSAGED_ANISETTE_COMMAND to a command that runs this script, e.g.
//
//   ssh you@your-mac osascript -l JavaScript mac-anisette.js
//
// It uses the same AOSKit / AuthKit calls macOS itself makes. Nothing is
// installed and nothing is sent anywhere: the headers go to stdout only.
ObjC.import('Foundation');

function run() {
    for (const name of ['AOSKit', 'AuthKit']) {
        const bundle = $.NSBundle.bundleWithPath('/System/Library/PrivateFrameworks/' + name + '.framework');
        if (bundle.isNil() || !bundle.load) {
            throw new Error('could not load ' + name + '.framework');
        }
    }
    const utilities = $.NSClassFromString('AOSUtilities');
    const device = $.NSClassFromString('AKDevice').currentDevice;
    const otp = utilities.retrieveOTPHeadersForDSID('-2');
    if (otp.isNil()) {
        throw new Error('this Mac returned no anisette data (is it signed in to an Apple Account?)');
    }
    const str = (v) => (v && !v.isNil() ? ObjC.unwrap(v) : null);
    const headers = {
        'X-Apple-I-MD': str(otp.objectForKey('X-Apple-MD')),
        'X-Apple-I-MD-M': str(otp.objectForKey('X-Apple-MD-M')),
        'X-Apple-I-MD-RINFO': '17106176',
        'X-Apple-I-MD-LU': str(device.localUserUUID),
        'X-Mme-Device-Id': str(device.uniqueDeviceIdentifier),
        'X-Mme-Client-Info': str(device.serverFriendlyDescription),
        'X-Apple-Locale': str(device.locale.localeIdentifier),
    };
    for (const key of ['X-Apple-I-MD', 'X-Apple-I-MD-M']) {
        if (!headers[key]) {
            throw new Error('this Mac returned no ' + key);
        }
    }
    return JSON.stringify(headers);
}
