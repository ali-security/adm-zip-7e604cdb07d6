"use strict";

const { expect } = require("chai");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");

// Regression tests for CVE-2026-76845 (symlink attack):
// sanitize() only keeps the textual entry path under the extraction root. If a
// symlink already exists inside the target directory, writing an entry through
// it (a directory component or the file itself) used to land outside the root.
// Extraction must refuse to follow such links.

const isWin = process.platform === "win32";

// create a link, returning false when the platform/user cannot (e.g. Windows
// without the symlink privilege) so the test can be skipped
function tryLink(target, path, isDir) {
    try {
        // junctions need no privilege on Windows and lstat reports them as links
        fs.symlinkSync(target, path, isDir ? (isWin ? "junction" : "dir") : "file");
        return true;
    } catch (e) {
        return false;
    }
}

function makeZip(entries) {
    const zip = new Zip();
    entries.forEach((e) => zip.addFile(e.name, e.content === undefined ? null : Buffer.from(e.content)));
    return new Zip(zip.toBuffer());
}

describe("extraction through pre-existing symlinks (CVE-2026-76845)", () => {
    let base, root, outside;

    beforeEach(() => {
        base = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-"));
        root = pth.join(base, "root");
        outside = pth.join(base, "outside");
        fs.mkdirSync(root);
        fs.mkdirSync(outside);
    });

    afterEach(() => {
        try {
            rimraf.sync(base);
        } catch (e) {
            // best-effort cleanup of the temporary directory
        }
    });

    it("extractAllTo refuses to write a file through a symlinked directory", function () {
        if (!tryLink(outside, pth.join(root, "link"), true)) this.skip();
        const zip = makeZip([{ name: "link/evil.txt", content: "pwned" }]);

        expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
        expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
    });

    it("extractAllTo refuses to create a directory through a symlinked directory", function () {
        if (!tryLink(outside, pth.join(root, "link"), true)) this.skip();
        const zip = makeZip([{ name: "link/sub/" }]);

        expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
        expect(fs.existsSync(pth.join(outside, "sub"))).to.be.false;
    });

    it("extractAllTo refuses to overwrite a file through a symlinked file", function () {
        const victim = pth.join(outside, "victim.txt");
        fs.writeFileSync(victim, "original");
        if (!tryLink(victim, pth.join(root, "victim.txt"), false)) this.skip();
        const zip = makeZip([{ name: "victim.txt", content: "pwned" }]);

        expect(() => zip.extractAllTo(root, true)).to.throw(/file in the way/);
        expect(fs.readFileSync(victim, "utf8")).to.equal("original");
    });

    it("extractAllTo refuses to create a file through a dangling symlink even without overwrite", function () {
        // existsSync() follows the link and reports false, so the overwrite flag does not protect here
        const victim = pth.join(outside, "created.txt");
        if (!tryLink(victim, pth.join(root, "created.txt"), false)) this.skip();
        const zip = makeZip([{ name: "created.txt", content: "pwned" }]);

        expect(() => zip.extractAllTo(root, false)).to.throw(/file in the way/);
        expect(fs.existsSync(victim)).to.be.false;
    });

    it("extractEntryTo refuses to write a file entry through a symlinked directory", function () {
        if (!tryLink(outside, pth.join(root, "link"), true)) this.skip();
        const zip = makeZip([{ name: "link/evil.txt", content: "pwned" }]);

        expect(() => zip.extractEntryTo("link/evil.txt", root, true, true)).to.throw(/file in the way/);
        expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
    });

    it("extractEntryTo refuses to overwrite a file entry through a symlinked file", function () {
        const victim = pth.join(outside, "victim.txt");
        fs.writeFileSync(victim, "original");
        if (!tryLink(victim, pth.join(root, "victim.txt"), false)) this.skip();
        const zip = makeZip([{ name: "victim.txt", content: "pwned" }]);

        expect(() => zip.extractEntryTo("victim.txt", root, true, true)).to.throw(/file in the way/);
        expect(fs.readFileSync(victim, "utf8")).to.equal("original");
    });

    it("extractEntryTo refuses to write an outFileName through a symlinked directory", function () {
        if (!tryLink(outside, pth.join(root, "link"), true)) this.skip();
        const zip = makeZip([{ name: "safe.txt", content: "pwned" }]);

        expect(() => zip.extractEntryTo("safe.txt", root, false, true, false, pth.join("link", "evil.txt"))).to.throw(/file in the way/);
        expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
    });

    it("extractEntryTo refuses to write directory children through a symlinked directory", function () {
        if (!tryLink(outside, pth.join(root, "link"), true)) this.skip();
        const zip = makeZip([{ name: "link/" }, { name: "link/evil.txt", content: "pwned" }]);

        expect(() => zip.extractEntryTo("link/", root, true, true)).to.throw(/file in the way/);
        expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
    });

    it("extractAllToAsync refuses to write a file through a symlinked directory", function (done) {
        if (!tryLink(outside, pth.join(root, "link"), true)) this.skip();
        const zip = makeZip([{ name: "link/evil.txt", content: "pwned" }]);

        let called = false;
        zip.extractAllToAsync(root, true, false, (err) => {
            if (called) return;
            called = true;
            try {
                expect(err).to.be.an("error");
                expect(err.message).to.match(/file in the way/);
                expect(fs.existsSync(pth.join(outside, "evil.txt"))).to.be.false;
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("extractAllToAsync refuses to overwrite a file through a symlinked file", function (done) {
        const victim = pth.join(outside, "victim.txt");
        fs.writeFileSync(victim, "original");
        if (!tryLink(victim, pth.join(root, "victim.txt"), false)) this.skip();
        const zip = makeZip([{ name: "victim.txt", content: "pwned" }]);

        let called = false;
        zip.extractAllToAsync(root, true, false, (err) => {
            if (called) return;
            called = true;
            try {
                expect(err).to.be.an("error");
                expect(err.message).to.match(/file in the way/);
                expect(fs.readFileSync(victim, "utf8")).to.equal("original");
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("extractAllToAsync refuses to create a directory through a symlinked directory", function (done) {
        if (!tryLink(outside, pth.join(root, "link"), true)) this.skip();
        const zip = makeZip([{ name: "link/sub/" }]);

        let called = false;
        zip.extractAllToAsync(root, true, false, (err) => {
            if (called) return;
            called = true;
            try {
                expect(err).to.be.an("error");
                expect(err.message).to.match(/Unable to create folder/);
                expect(fs.existsSync(pth.join(outside, "sub"))).to.be.false;
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("still extracts when the target directory itself is reached through a symlink", function () {
        const realRoot = pth.join(base, "real");
        fs.mkdirSync(realRoot);
        const linkedRoot = pth.join(base, "linked");
        if (!tryLink(realRoot, linkedRoot, true)) this.skip();
        const zip = makeZip([{ name: "dir/" }, { name: "dir/file.txt", content: "ok" }]);

        zip.extractAllTo(linkedRoot, true);
        expect(fs.readFileSync(pth.join(realRoot, "dir", "file.txt"), "utf8")).to.equal("ok");
    });
});
