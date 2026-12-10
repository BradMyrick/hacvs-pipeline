// Reads the rule catalogue of an installed solhint package and prints it as JSON.
// Usage: node catalogue.cjs <path to the solhint package>
// Every field is read from the package. Nothing is typed from memory.
const path = require('path')
const pkg = path.resolve(process.argv[2])
const categories = ['best-practices', 'deprecations', 'gas-consumption', 'miscellaneous', 'naming',
                    'order', 'security']
const recommended = require(path.join(pkg, 'conf/rulesets/solhint-recommended.js'))
const Reporter = require(path.join(pkg, 'lib/reporter'))
const config = require(path.join(pkg, 'lib/config')).from({ rules: {} })
const reporter = new Reporter([], config)
const out = { solhint: require(path.join(pkg, 'package.json')).version,
              node: process.version, categories: {} }
let total = 0
for (const cat of categories) {
  // Each category exports a factory (reporter, config, inputSrc, tokens, fileName).
  const rules = require(path.join(pkg, 'lib/rules', cat, 'index'))(
    reporter, config, '', [], 'x.sol')
  out.categories[cat] = rules.map((r) => {
    const m = r.meta || {}
    const options = Array.isArray(m.defaultSetup) ? m.defaultSetup : (m.defaultSetup === undefined ? [] : [m.defaultSetup])
    return {
      rule: r.ruleId,
      recommended: Object.prototype.hasOwnProperty.call(recommended.rules, r.ruleId)
        ? recommended.rules[r.ruleId] : null,
      default: options.length > 1 ? options : null,
      deprecated: m.deprecated === true ? (m.deprecationMessage || '') : null,
      description: String((m.docs && (typeof m.docs === 'string' ? m.docs : m.docs.description)) || '')
        .replace(/\s+/g, ' ').trim(),
    }
  }).sort((a, b) => a.rule.localeCompare(b.rule))
  total += out.categories[cat].length
}
out.total = total
process.stdout.write(JSON.stringify(out, null, 2) + '\n')
