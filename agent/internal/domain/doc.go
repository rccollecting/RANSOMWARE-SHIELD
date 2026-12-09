// Package domain es el núcleo PURO del agente (design §3, §4.3, §4.4, §4.6):
// motor de score, allowlist, decisión y aplicación de políticas firmadas.
//
// Reglas (las controla arch_test.go con `go list -deps`): solo stdlib más
// los contratos compartidos (contracts/gen/go/shieldv1 y
// contracts/policyguard). Nada de adaptadores, red, disco ni
// golang.org/x/sys/windows. Todo es determinista: el tiempo entra como
// parámetro, así los tests corren en cualquier SO.
package domain
