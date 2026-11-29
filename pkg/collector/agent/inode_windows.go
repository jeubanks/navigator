package agent

import "errors"

var errUnsupported = errors.New("only on Linux")

func nsInode(string) (uint64, error) { return 0, errUnsupported }

func statfs(string) error { return errUnsupported }
