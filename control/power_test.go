// SPDX-License-Identifier: Apache-2.0

package control_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	acl "github.com/glebvmx/rattle-acl-engine/control"
)

// Each guest boots with an empty kernel ruleset. Only the private ext4 disk
// crosses the power boundary. The baseline is an independent cold-start
// fixture in the initramfs, never read from the unconfirmed transaction.
func guestBoot(t *testing.T, ctx context.Context) {
	isolated(t, ctx)
	lockWriter(t, true)
	id := bootID(t)
	base := read(t, "/baseline")
	switch os.Getenv("ACL_PHASE") {
	case "apply":
		install(t, ctx, base)
		probe := startManagement(t, ctx)
		probe(2222, true)
		probe(2223, true)
		before := snapshot{namespace(t), listing(t, ctx)}
		c := prepare(t, ctx, before, read(t, "/candidate"), base)
		data, err := json.Marshal(c)
		must(t, err)
		point := os.Getenv("ACL_POINT")
		submitUntil(t, ctx, c, point)
		if point == "after-readback" {
			checkServiceDrop(t, ctx, c.Transaction, probe)
		}
		fmt.Println("CUT", os.Getenv("ACL_RUN"), id, pin(data))
		<-ctx.Done()
		t.Fatal("power cut missed")
	case "recover":
		c := reload(t, os.Getenv("ACL_PIN"))
		if id == c.Boot || c.Boot != os.Getenv("ACL_PRIOR") || !bytes.Equal(c.Rollback, base) ||
			!bytes.Equal(c.Transaction, read(t, "/candidate")) {
			t.Fatal("wrong boot or journal")
		}
		// Model inode reuse. The same previous listing would otherwise pass.
		ns := c.Fence.Namespace
		if side, err := c.observe(c.Boot, ns, generation, c.Previous); err != nil || side != "previous" {
			t.Fatal("invalid saved fence", side, err)
		}
		if _, err := c.observe(id, ns, generation, c.Previous); err == nil {
			t.Fatal("old authority survived reboot")
		}
		install(t, ctx, base)
		probe := startManagement(t, ctx)
		probe(2222, true)
		probe(2223, true)
		must(t, acl.CheckReadback(base, listing(t, ctx)))
		fmt.Println("RECOVERED", os.Getenv("ACL_RUN"), id)
	default:
		t.Fatal("unknown boot phase")
	}
}

func powerCut(t *testing.T, ctx context.Context, qemu string, baseline, candidate []byte, point string) {
	if !filepath.IsAbs(qemu) {
		t.Fatal("ACL_QEMU must be absolute")
	}
	dir := t.TempDir()
	exe, err := os.Executable()
	must(t, err)
	script, err := filepath.Abs("../scripts/recovery-image.sh")
	must(t, err)
	must(t, os.WriteFile(dir+"/baseline", baseline, 0600))
	must(t, os.WriteFile(dir+"/candidate", candidate, 0600))
	disk, err := os.OpenFile(dir+"/disk.raw", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	must(t, err)
	must(t, disk.Truncate(64<<20))
	must(t, disk.Close())
	run := func(name string, args ...string) {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, out)
		}
	}
	run("mke2fs", "-q", "-t", "ext4", "-E", "lazy_itable_init=0,lazy_journal_init=0", "disk.raw")
	run("bash", script, exe)
	kernel := "/boot/vmlinuz-" + strings.TrimSpace(string(read(t, "/proc/sys/kernel/osrelease")))
	var nonce [16]byte
	_, err = rand.Read(nonce[:])
	must(t, err)
	token := fmt.Sprintf("%x", nonce)
	prior, digest := "", ""
	boot := func(phase string) {
		args := "console=ttyS0 quiet panic=-1 ACL_RUN=" + token + " ACL_PHASE=" + phase + " ACL_POINT=" + point
		if phase == "recover" {
			args += " ACL_PRIOR=" + prior + " ACL_PIN=" + digest
		}
		cmd := exec.CommandContext(ctx, qemu, "-nodefaults", "-no-user-config", "-nographic",
			"-no-reboot", "-monitor", "none", "-serial", "stdio", "-nic", "none", "-m", "512",
			"-machine", "pc,accel=tcg", "-cpu", "max", "-kernel", kernel, "-initrd", "initrd",
			"-drive", "file=disk.raw,format=raw,if=virtio,cache=none", "-append", args)
		cmd.Dir, cmd.Stderr = dir, os.Stderr
		out, err := cmd.StdoutPipe()
		must(t, err)
		must(t, cmd.Start())
		defer func() {
			if cmd.ProcessState == nil {
				cmd.Process.Kill()
				cmd.Wait()
			}
		}()
		restored := false
		scanner := bufio.NewScanner(out)
		for scanner.Scan() {
			line := scanner.Text()
			t.Log(line)
			fields := strings.Fields(line)
			if len(fields) < 2 || fields[1] != token {
				continue
			}
			if phase == "apply" && len(fields) == 4 && fields[0] == "CUT" && len(fields[2]) == 36 && len(fields[3]) == 64 {
				prior, digest = fields[2], fields[3]
				killed(t, cmd)
				return
			}
			if phase == "recover" && len(fields) == 3 && fields[0] == "RECOVERED" && len(fields[2]) == 36 && fields[2] != prior {
				restored = true
			}
			if restored && line == "FINISHED "+token {
				killed(t, cmd)
				return
			}
		}
		t.Fatal("missing guest result", phase, scanner.Err(), cmd.Wait())
	}
	boot("apply")
	boot("recover")
}
