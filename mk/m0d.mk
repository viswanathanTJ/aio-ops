# M0d (design system + mobile shell) targets. Included by the Makefile via -include mk/*.mk.
.PHONY: m0d-check-motion

# Motion lint: only transform/opacity may animate (scripts/check-motion.sh).
m0d-check-motion:
	sh scripts/check-motion.sh
