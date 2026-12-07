# M0d (design system + mobile shell) targets. Included by the Makefile via -include mk/*.mk.
.PHONY: m0d-check-motion m0d-check m0d-e2e-mobile

# Path filter for the phone e2e run; set empty to run the whole suite at phone sizes.
M0D_E2E_SPECS ?= tests/m0d-

# Motion lint: only transform/opacity may animate (scripts/check-motion.sh).
m0d-check-motion:
	sh scripts/check-motion.sh

# Motion lint, its self-test and the lane unit tests.
m0d-check: m0d-check-motion
	sh scripts/tests/m0d-motion/run.sh
	cd web && npx vitest run src/lib/brand src/lib/components src/lib/styles

# Phone-size e2e. The binary and fake agent must be built first (`make e2e` builds them).
m0d-e2e-mobile:
	cd e2e && npx playwright test -c tests/m0d-mobile.config.ts $(M0D_E2E_SPECS)
