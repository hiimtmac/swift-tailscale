# External-consumer proxy tests

This package runs the core `Tests/TailscaleProxyTests` suite against the `TailscaleProxy` library product from a separate package, so the suite also covers the product boundary that adapters and applications see. The tests are linked, not copied; the core suite remains their owner.

From the `swift-tailscale` package root, in the standard bounded serial scope:

```sh
swift test --package-path Validation/ProxyConsumer --no-parallel --force-resolved-versions
python3 scripts/test-tsan.py --package-path Validation/ProxyConsumer
```

The ThreadSanitizer suite (`proxy-consumer`) verifies that the proxy, its dependencies and the transfer, failure, deadline and ownership test objects are instrumented in this external-consumer build.
