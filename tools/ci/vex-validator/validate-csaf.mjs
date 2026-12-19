// Usage: node validate-csaf.mjs <csaf.json>
// Runs the CSAF 2.0 schema tests and all mandatory tests (which include the csaf_vex profile tests 6.1.27.x).
import { readFile } from 'node:fs/promises'
import validate from '@secvisogram/csaf-validator-lib/validate.js'
import * as basic from '@secvisogram/csaf-validator-lib/basic.js'

const file = process.argv[2]
const document = JSON.parse(await readFile(file, 'utf8'))
const result = await validate(Object.values(basic), document)
let failed = false
for (const test of result.tests) {
  for (const error of test.errors ?? []) {
    failed = true
    console.error(`${test.name}: ${error.instancePath} ${error.message}`)
  }
  for (const warning of test.warnings ?? []) {
    console.warn(`warning ${test.name}: ${warning.instancePath} ${warning.message}`)
  }
}
console.log(`${file}: ${result.tests.length} tests, ${failed ? 'FAILED' : 'valid'}`)
process.exit(failed || !result.isValid ? 1 : 0)
