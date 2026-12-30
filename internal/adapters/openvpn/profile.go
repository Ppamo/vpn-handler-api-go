package openvpn

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// forbiddenDirectives would run programs, detach the child, move its logs or
// change its identity, taking it out of the controller's hands.
var forbiddenDirectives = []string{
	"auth-user-pass-verify", "cd", "chroot", "client-connect", "client-crresponse",
	"client-disconnect", "config", "daemon", "down", "down-pre", "group", "inetd",
	"ipchange", "iproute", "learn-address", "log", "log-append", "mktun", "plugin",
	"rmtun", "route-pre-down", "route-up", "script-security", "syslog", "status",
	"tls-crypt-v2-verify", "tls-verify", "up", "up-restart", "user", "writepid",
}

// checkProfile verifies that an OpenVPN client profile is a plain UDP client
// configuration without directives that escape the controller.
func checkProfile(data []byte) error {
	var client, remote bool
	inline := "" // name of the inline file block being skipped
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if inline != "" {
			if line == "</"+inline+">" {
				inline = ""
			}
			continue
		}
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '<' && strings.HasSuffix(line, ">") {
			// <connection> blocks contain directives, not file contents.
			if name := strings.Trim(line, "<>"); name != "connection" && name != "/connection" {
				inline = name
			}
			continue
		}
		fields := strings.Fields(line)
		name := strings.TrimPrefix(fields[0], "--")
		if strings.ContainsAny(name, `"'\`) {
			return fmt.Errorf("line %d: quoted directive names are not accepted", i+1)
		}
		if slices.Contains(forbiddenDirectives, name) || strings.HasPrefix(name, "management") {
			return fmt.Errorf("line %d: directive %q is not allowed", i+1, name)
		}
		switch name {
		case "client":
			client = true
		case "remote":
			remote = len(fields) > 1
			if len(fields) > 3 && !strings.HasPrefix(fields[3], "udp") {
				return fmt.Errorf("line %d: only UDP remotes are supported", i+1)
			}
		case "proto":
			if len(fields) < 2 || !strings.HasPrefix(fields[1], "udp") {
				return fmt.Errorf("line %d: only UDP profiles are supported", i+1)
			}
		}
	}
	switch {
	case inline != "":
		return fmt.Errorf("inline block <%s> is not closed", inline)
	case !client:
		return errors.New("missing client directive")
	case !remote:
		return errors.New("missing remote directive")
	}
	return nil
}
