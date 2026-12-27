package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/SableWarden/sablewarden/internal/junkmail"
)

// checkMail prints the throwaway addresses among those given as arguments, or as lines of
// the input. Nothing leaves this computer.
func checkMail(args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("mail", flag.ExitOnError)
	list := fs.Bool("list", false, "print all known domains")
	file := fs.String("file", "", "more domains, one in each line")
	fs.Parse(args)
	if *list {
		_, err := io.WriteString(out, junkmail.Raw)
		return err
	}
	l, err := junkmail.New(*file, nil)
	if err != nil {
		return err
	}
	seen, found := 0, 0
	check := func(a string) {
		if a == "" {
			return
		}
		seen++
		if l.Match(a) != "" {
			found++
			fmt.Fprintln(out, a)
		}
	}
	for _, a := range fs.Args() {
		check(a)
	}
	if fs.NArg() == 0 {
		sc := bufio.NewScanner(in)
		for sc.Scan() {
			check(sc.Text())
		}
		if err := sc.Err(); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "%d of %d addresses are at throwaway services.\n", found, seen)
	return nil
}
