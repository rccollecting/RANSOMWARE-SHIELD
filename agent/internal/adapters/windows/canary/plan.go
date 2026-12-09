package canary

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Profile es un perfil de usuario real del equipo.
type Profile struct {
	SID  string
	Root string // C:\Users\ana
	// Folders tiene la ruta resuelta de documents, desktop y pictures (si
	// el usuario las redirigió, por ejemplo con Known Folder Move).
	Folders map[string]string
}

// Share es un recurso compartido local.
type Share struct {
	Name string
	Path string
}

// Placement es una carpeta donde va un juego de canarios.
type Placement struct {
	Location string // ubicación simbólica de la política
	Dir      string
	Share    bool
}

// PlanInput reúne lo que se descubrió del equipo.
type PlanInput struct {
	Policy   shieldv1.CanaryPolicy
	Profiles []Profile
	Volumes  []string
	Shares   []Share
	// Exists informa si la carpeta existe (no se crean carpetas de usuario).
	Exists func(dir string) bool
	// Synced informa si la carpeta está sincronizada con la nube.
	Synced func(dir string) (SyncRoot, bool)
}

// Plan decide dónde van los canarios y qué ubicaciones se saltean.
// Si documentos, escritorio o imágenes están sincronizados, se saltean, se
// informan y se usa la raíz del perfil (si tampoco está sincronizada).
func Plan(in PlanInput) (placements []Placement, skipped []string) {
	if !in.Policy.Enabled {
		return nil, nil
	}
	want := map[string]bool{}
	for _, l := range in.Policy.Locations {
		want[l] = true
	}
	exists := in.Exists
	if exists == nil {
		exists = func(string) bool { return true }
	}
	synced := in.Synced
	if synced == nil {
		synced = func(string) (SyncRoot, bool) { return SyncRoot{}, false }
	}
	seen := map[string]int{}
	add := func(loc, dir string, share bool) bool {
		if dir == "" || !exists(dir) {
			return false
		}
		if r, ok := synced(dir); ok {
			skipped = append(skipped, fmt.Sprintf("%s: %s (%s)", loc, dir, r.Provider))
			return false
		}
		k := normDir(dir)
		if i, ok := seen[k]; ok {
			if share {
				placements[i].Share = true
			}
			return true
		}
		seen[k] = len(placements)
		placements = append(placements, Placement{Location: loc, Dir: filepath.Clean(dir), Share: share})
		return true
	}
	for _, p := range in.Profiles {
		fallback := false
		for _, loc := range []string{shieldv1.CanaryDocuments, shieldv1.CanaryDesktop, shieldv1.CanaryPictures} {
			if !want[loc] {
				continue
			}
			dir := p.Folders[loc]
			if dir == "" || !exists(dir) {
				continue
			}
			if !add(loc, dir, false) {
				fallback = true
			}
		}
		if want[shieldv1.CanaryProfileRoot] || fallback {
			add(shieldv1.CanaryProfileRoot, p.Root, false)
		}
	}
	if want[shieldv1.CanaryVolumeRoots] {
		for _, v := range in.Volumes {
			add(shieldv1.CanaryVolumeRoots, v, false)
		}
	}
	if want[shieldv1.CanaryShareRoots] {
		for _, s := range in.Shares {
			add(shieldv1.CanaryShareRoots, s.Path, true)
		}
	}
	return placements, skipped
}

// Desired arma la lista de canarios que deberían existir en este período.
func Desired(secret []byte, placements []Placement, kinds []string, period int64, now time.Time) []Entry {
	if len(kinds) == 0 {
		kinds = AllKinds
	}
	var out []Entry
	for _, p := range placements {
		for _, k := range kinds {
			name, seed := Name(secret, p.Dir, k, period)
			out = append(out, Entry{
				Path: filepath.Join(p.Dir, name), Dir: p.Dir, Kind: k, Location: p.Location,
				Share: p.Share, Seed: seed, Period: period, Created: now.UTC().Truncate(time.Second),
			})
		}
	}
	return out
}

// Diff compara el estado con lo deseado.
type Diff struct {
	Create []Entry // faltan
	Keep   []Entry // ya están (con los datos del estado, actualizando ubicación y share)
	Remove []Entry // sobran: rotación, ubicación quitada, carpeta sincronizada
}

// Reconcile calcula qué crear, mantener y borrar.
func Reconcile(current, desired []Entry) Diff {
	cur := map[string]Entry{}
	for _, e := range current {
		cur[strings.ToLower(e.Path)] = e
	}
	var d Diff
	used := map[string]bool{}
	for _, w := range desired {
		k := strings.ToLower(w.Path)
		if used[k] {
			continue
		}
		used[k] = true
		if e, ok := cur[k]; ok && !e.Retiring {
			e.Location, e.Share = w.Location, w.Share
			d.Keep = append(d.Keep, e)
			continue
		}
		d.Create = append(d.Create, w)
	}
	for _, e := range current {
		if !used[strings.ToLower(e.Path)] || e.Retiring {
			d.Remove = append(d.Remove, e)
		}
	}
	sort.Slice(d.Remove, func(i, j int) bool { return d.Remove[i].Path < d.Remove[j].Path })
	return d
}
