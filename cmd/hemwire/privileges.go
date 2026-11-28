package main

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// dropPrivileges переключает процесс на непривилегированного пользователя.
//
// Функция ничего не делает, если пользователь не задан или если процесс не
// имеет прав на переключение.
func dropPrivileges(name string) error {
	if name == "" {
		return nil
	}

	usr, err := user.Lookup(name)
	if err != nil {
		return fmt.Errorf("user %q: %w", name, err)
	}
	uid, err := strconv.Atoi(usr.Uid)
	if err != nil {
		return fmt.Errorf("user %q: invalid uid %q", name, usr.Uid)
	}
	gid, err := strconv.Atoi(usr.Gid)
	if err != nil {
		return fmt.Errorf("user %q: invalid gid %q", name, usr.Gid)
	}

	if os.Geteuid() != 0 {
		// Процесс не обладает привилегиями, сбрасывать нечего.
		return nil
	}

	// Сначала устанавливается группа, чтобы у процесса остались права на
	// смену пользователя.
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("setgid: %w", err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid: %w", err)
	}
	return nil
}
