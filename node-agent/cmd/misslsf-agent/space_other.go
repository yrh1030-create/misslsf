//go:build !linux

package main

func freeMiB(string) int64 { return -1 }
