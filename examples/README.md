# Examples

- scope.txt          - plain-text scope list (one pattern per line)
- scope_h1.csv       - HackerOne CSV scope export shape
- scope_advanced.json- HackerOne advanced-mode scope JSON shape
- capture.har.sample - minimal HAR entry for testing har import

Try:
  bountyops init demo
  bountyops scope import examples/scope.txt
  bountyops scope check https://api.example.com/v1
