package filemon

import (
	"regexp"
	"strings"
)

// noteExts son las extensiones típicas de notas de rescate.
var noteExts = map[string]bool{
	".txt": true, ".hta": true, ".html": true, ".htm": true, ".rtf": true, ".url": true,
}

// knownNoteNames son nombres exactos (en minúscula) de notas de familias
// conocidas: STOP/Djvu, WannaCry, Ryuk, LockBit, Dharma, Conti, etc.
var knownNoteNames = map[string]bool{
	"_readme.txt":                  true,
	"@please_read_me@.txt":         true,
	"@wanadecryptor@.txt":          true,
	"ryukreadme.txt":               true,
	"ryukreadme.html":              true,
	"restore-my-files.txt":         true,
	"readme_for_decrypt.txt":       true,
	"how_to_decrypt.txt":           true,
	"how_to_decrypt.html":          true,
	"how_to_decrypt.hta":           true,
	"how to decrypt files.txt":     true,
	"decrypt_instructions.txt":     true,
	"decrypt_instructions.html":    true,
	"help_decrypt.txt":             true,
	"help_decrypt.html":            true,
	"help_restore_files.txt":       true,
	"#decrypt_my_files#.txt":       true,
	"files encrypted.txt":          true,
	"info.hta":                     true,
	"readme-warning.txt":           true,
	"conti_readme.txt":             true,
	"readme.conti.txt":             true,
	"how_to_recover_data.html":     true,
	"recovery_instructions.txt":    true,
	"your_files_are_encrypted.txt": true,
	"!!!_read_me_!!!.txt":          true,
	"decryption_instructions.txt":  true,
	"!readme!.hta":                 true,
}

// Patrón genérico: una palabra de "recuperar/descifrar" Y una de "nota".
var (
	noteVerb = regexp.MustCompile(`decrypt|recover|restore|encrypt|ransom|unlock|locked`)
	noteNoun = regexp.MustCompile(`how|read|instruction|help|note|info|attention|warning|files|your|my`)
)

// benignRepeated son nombres que los instaladores y descompresores crean en
// muchas carpetas a la vez (licencias de paquetes, etc.).
var benignRepeatedPrefixes = []string{
	"license", "licence", "copying", "notice", "third_party", "third-party",
	"thirdpartynotices", "authors", "changelog", "changes", "history", "credits", "patents",
}

// IsKnownRansomNote informa si el nombre (sin ruta) coincide con una nota
// de rescate conocida o con el patrón genérico.
func IsKnownRansomNote(base string) bool {
	b := strings.ToLower(base)
	if knownNoteNames[b] {
		return true
	}
	ext := extOf(b)
	if !noteExts[ext] {
		return false
	}
	stem := strings.TrimSuffix(b, ext)
	return noteVerb.MatchString(stem) && noteNoun.MatchString(stem)
}

// isNoteCandidate informa si un archivo nuevo con este nombre cuenta para la
// regla "mismo nombre en N carpetas".
func isNoteCandidate(base string) bool {
	b := strings.ToLower(base)
	if !noteExts[extOf(b)] {
		return false
	}
	for _, p := range benignRepeatedPrefixes {
		if strings.HasPrefix(b, p) {
			return false
		}
	}
	return true
}
