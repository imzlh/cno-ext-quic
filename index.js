let quic = import.meta.use('@cnojs/quic');
if (quic === null) {
    // The startup loader may already have registered the dynamic extension.
    // Reuse it before attempting to register the package-local payload.
    quic = import.meta.use('ext:quic');
}
if (quic === null) {
    const os = import.meta.use('os');
    const fs = import.meta.use('fs');
    const sysname = os.uname().sysname;
    const windows = sysname.startsWith('Windows');
    const extensions = windows ? ['dll'] : sysname === 'Darwin' ? ['dylib', 'so'] : ['so'];
    for (const ext of extensions) {
        const nativePath = import.meta.dirname + '/native.' + ext;
        if (fs.exists(nativePath)) {
            import.meta.register('ext:quic', nativePath);
            break;
        }
    }
    quic = import.meta.use('ext:quic');
}
export default quic;
