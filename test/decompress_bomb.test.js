"use strict";

const { expect } = require("chai");
const zlib = require("zlib");
const Zip = require("../adm-zip");
const Utils = require("../util");

// Regression test for CVE-2026-39244:
// adm-zip allocated the entry output buffer from the attacker-declared
// uncompressed size (central-directory / local-header size field) before any
// validation. A tiny crafted archive could declare a ~4 GB size and force a
// matching Buffer.alloc, OOM-killing the process. The allocation must be bound
// by the data actually present in the archive, not by the declared size.

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Build a single-entry zip that declares `declaredSize` uncompressed bytes while
// only carrying `content` bytes of payload. Unless `crc` is given the crc is 0,
// i.e. deliberately wrong: alloc used to happen before the crc check.
function craftBomb(declaredSize, method, content, crc) {
    const name = Buffer.from("a");
    crc = crc >>> 0;
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        name,
        content
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        name
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return Buffer.concat([lfh, cd, eocd]);
}

describe("decompression bomb (declared size) - CVE-2026-39244", () => {
    const DECLARED = 3 * 1024 * 1024 * 1024; // ~3 GB, far above any plausible RSS budget

    it("does not allocate the declared size for a STORED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 0 /* STORED */, Buffer.from("A")));
        const before = process.memoryUsage().rss;
        // invalid crc -> must throw, but crucially without committing gigabytes
        expect(() => zip.getEntries()[0].getData()).to.throw(/CRC32/);
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("does not allocate the declared size for a DEFLATED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 8 /* DEFLATED */, Buffer.from([0x00])));
        const before = process.memoryUsage().rss;
        // bogus deflate stream / crc -> must throw without a huge eager allocation
        expect(() => zip.getEntries()[0].getData()).to.throw();
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("still reads a legitimate STORED entry", () => {
        const zip = new Zip();
        zip.addFile("s.bin", Buffer.from([1, 2, 3, 4, 5]));
        const round = new Zip(zip.toBuffer());
        expect([...round.readFile("s.bin")]).to.eql([1, 2, 3, 4, 5]);
    });

    it("still reads a legitimate DEFLATED entry", () => {
        const zip = new Zip();
        const payload = Buffer.from("hello world ".repeat(5000));
        zip.addFile("d.txt", payload);
        const round = new Zip(zip.toBuffer());
        expect(round.readFile("d.txt").equals(payload)).to.equal(true);
    });
});

// Regression test for GHSA-c6fg-446q-cg94:
// getDataAsync() streamed the entry through zlib.createInflateRaw(), which ignores
// maxOutputLength, so the declared-size cap enforced by the synchronous getData()
// path was silently bypassed. A tiny archive that declares a 1-byte (or 0-byte)
// uncompressed size could still inflate to an arbitrarily large buffer.
describe("decompression bomb (async size cap) - GHSA-c6fg-446q-cg94", () => {
    const nodeMajor = +process.versions.node.split(".")[0];
    const REAL = 8 * 1024 * 1024; // what the entry really inflates to
    const payload = Buffer.alloc(REAL, 0x41);
    const deflated = zlib.deflateRawSync(payload);
    const crc = Utils.crc32(payload); // valid crc: only the declared size lies

    // Collect every invocation of the getDataAsync callback; resolves a little
    // after the first one so a second (late) invocation would be observed too.
    function readAsync(entry, done) {
        const calls = [];
        entry.getDataAsync(function (data, err) {
            calls.push({ data, err });
            if (calls.length === 1) setTimeout(() => done(calls), 50);
        });
    }

    it("getDataAsync rejects an entry that inflates past its declared size", (done) => {
        const zip = new Zip(craftBomb(1, 8 /* DEFLATED */, deflated, crc));
        const entry = zip.getEntries()[0];
        expect(entry.header.size).to.equal(1);
        readAsync(entry, (calls) => {
            try {
                expect(calls).to.have.lengthOf(1);
                expect(calls[0].err, "async read must fail instead of returning the bomb").to.be.an("error");
                expect(calls[0].err.message).to.match(/exceeds the declared uncompressed size/);
                expect(calls[0].data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("getDataAsync and getData agree on the same capped entry", (done) => {
        const zip = new Zip(craftBomb(1, 8 /* DEFLATED */, deflated, crc));
        const entry = zip.getEntries()[0];
        if (nodeMajor >= 15) {
            // sync path is capped by zlib's maxOutputLength
            expect(() => entry.getData()).to.throw();
        }
        entry.getDataAsync(function (data, err) {
            try {
                expect(err).to.be.an("error");
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("readFileAsync does not return the inflated bomb", (done) => {
        const zip = new Zip(craftBomb(1, 8 /* DEFLATED */, deflated, crc));
        zip.readFileAsync(zip.getEntries()[0], function (data, err) {
            try {
                expect(err).to.be.an("error");
                expect(data.length).to.be.below(REAL);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("a declared size of 0 does not disable the cap", (done) => {
        const zip = new Zip(craftBomb(0, 8 /* DEFLATED */, deflated, crc));
        const entry = zip.getEntries()[0];
        if (nodeMajor >= 15) {
            // sync path: zlib's maxOutputLength is only applied on node >= 15
            expect(() => entry.getData()).to.throw();
        }
        readAsync(entry, (calls) => {
            try {
                expect(calls).to.have.lengthOf(1);
                expect(calls[0].err).to.be.an("error");
                expect(calls[0].err.message).to.match(/exceeds the declared uncompressed size/);
                expect(calls[0].data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("still reads a genuinely empty DEFLATED entry (declared size 0)", (done) => {
        const empty = zlib.deflateRawSync(Buffer.alloc(0));
        const zip = new Zip(craftBomb(0, 8 /* DEFLATED */, empty, Utils.crc32(Buffer.alloc(0))));
        const entry = zip.getEntries()[0];
        expect(entry.getData().length).to.equal(0);
        entry.getDataAsync(function (data, err) {
            try {
                expect(err).to.equal(undefined);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("still reads a legitimate DEFLATED entry with getDataAsync", (done) => {
        const zip = new Zip();
        const legit = Buffer.from("hello world ".repeat(5000));
        zip.addFile("d.txt", legit);
        const round = new Zip(zip.toBuffer());
        round.getEntry("d.txt").getDataAsync(function (data, err) {
            try {
                expect(err).to.equal(undefined);
                expect(data.equals(legit)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });
});
