package main

// Several sites with one OpenLiteSpeed reload (op site.apply.many): a PHP version change of many
// sites would otherwise reload the server once per site. Each site runs through siteApply as usual, one
// at a time, up to the point where OpenLiteSpeed must read its new vhost. There it waits. When every site
// has come that far, or has failed before it, all vhosts are written and loaded together, and each site
// is checked. If one does not answer, all are taken back and applied one by one, so a failure is still
// tied to its own site and the others are changed.

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"time"
)

// olsBatchMax bounds a batch: nothing else of the queue runs meanwhile.
const olsBatchMax = 10

// olsChange is one site's new vhost: render reads its .htaccess rules (slow, without olsMu), write puts
// it in place, restore takes it back.
type olsChange struct {
	site    olsSite
	render  func()
	write   func() error
	restore func()
}

// olsApplyOne writes one site's vhost and loads it. The caller holds olsMu.
func olsApplyOne(c olsChange) error {
	if err := c.write(); err != nil {
		c.restore()
		return err
	}
	return olsCommit(c.site.Domain, c.site.Root, c.restore)
}

type olsBatch struct {
	turn    sync.Mutex // held by the one site that runs; everything below belongs to it
	left    int        // sites that have neither come to commit nor ended
	changes []olsChange
	results []chan error
	apply   func([]olsChange) []error // olsApplyChanges, or a test's
}

// commit waits until the other sites are here too and returns what became of this one. The caller
// holds turn, and has it again afterwards.
func (b *olsBatch) commit(c olsChange) error {
	result := make(chan error, 1)
	b.changes, b.results = append(b.changes, c), append(b.results, result)
	b.arrived()
	b.turn.Unlock()
	err := <-result
	b.turn.Lock()
	return err
}

// arrived counts a site that is at commit or ended. The last one loads the changes.
func (b *olsBatch) arrived() {
	if b.left--; b.left > 0 || len(b.changes) == 0 {
		return
	}
	errs := func() (errs []error) {
		defer func() {
			if r := recover(); r != nil { // the others wait for an answer
				log.Printf("site.apply.many: panic: %v", r)
				errs = make([]error, len(b.changes))
				for i := range errs {
					errs[i] = errors.New("internal error")
				}
			}
		}()
		return b.apply(b.changes)
	}()
	for i, result := range b.results {
		result <- errs[i]
	}
}

// run runs job once per site and returns their errors.
func (b *olsBatch) run(n int, job func(i int) error) []error {
	b.left = n
	errs := make([]error, n)
	var wait sync.WaitGroup
	for i := range n {
		wait.Add(1)
		go func() {
			defer wait.Done()
			b.turn.Lock()
			defer b.turn.Unlock()
			waiting := len(b.changes)
			func() {
				defer func() {
					if r := recover(); r != nil {
						log.Printf("site.apply.many: panic: %v", r)
						errs[i] = fmt.Errorf("internal error: %v", r)
					}
				}()
				errs[i] = job(i)
			}()
			// Still before the shared reload: this site never came to it.
			if b.left > 0 && len(b.changes) == waiting {
				b.arrived()
			}
		}()
	}
	wait.Wait()
	return errs
}

// olsApplyChanges loads all changes with one reload, or, when that fails, each on its own.
func olsApplyChanges(changes []olsChange) []error {
	for _, c := range changes {
		c.render()
	}
	olsMu.Lock()
	defer olsMu.Unlock()
	errs := make([]error, len(changes))
	if len(changes) > 1 {
		restore := func(n int) func() {
			return func() {
				for _, c := range changes[:n] {
					c.restore()
				}
			}
		}
		var err error
		sites := []olsSite{}
		for i, c := range changes {
			if err = c.write(); err != nil {
				restore(i + 1)()
				break
			}
			sites = append(sites, c.site)
		}
		if err == nil {
			err = olsCommitSites(sites, restore(len(changes)))
		}
		if err == nil {
			return errs
		}
		log.Printf("OpenLiteSpeed: %d sites together: %v; applying them one by one", len(changes), err)
		// The reload that took them back hands over asynchronously: the next check compares with the old answer.
		time.Sleep(2 * time.Second)
	}
	for i, c := range changes {
		errs[i] = olsApplyOne(c)
	}
	return errs
}

// siteApplyMany is the op site.apply.many: {"sites": [the payloads of site.apply]}, OpenLiteSpeed only.
// The answer has one entry per site, in order: an error, or none.
func siteApplyMany(payload map[string]any) (map[string]any, error) {
	raw, _ := payload["sites"].([]any)
	if len(raw) == 0 || len(raw) > olsBatchMax {
		return nil, fmt.Errorf("1 to %d sites", olsBatchMax)
	}
	if currentStack() != "openlitespeed" {
		return nil, errors.New("only on the OpenLiteSpeed web stack")
	}
	sites, seen := []map[string]any{}, map[string]bool{}
	for _, item := range raw {
		site, ok := item.(map[string]any)
		domain := str(site, "domain")
		if !ok || seen[domain] {
			return nil, errors.New("each site once")
		}
		seen[domain] = true
		sites = append(sites, site)
	}
	batch := &olsBatch{apply: olsApplyChanges}
	errs := batch.run(len(sites), func(i int) error {
		_, err := siteApplyIn(batch, sites[i])
		return err
	})
	results := []map[string]any{}
	for i, err := range errs {
		result := map[string]any{"domain": str(sites[i], "domain")}
		if err != nil {
			result["error"] = err.Error()
		}
		results = append(results, result)
	}
	return map[string]any{"sites": results}, nil
}
