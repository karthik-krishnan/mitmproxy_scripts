    # Example mitmproxy script (e.g., multi_reverse_proxy.py)
    from mitmproxy import http

    class MultiReverseProxy:
        def request(self, flow: http.HTTPFlow):
            if flow.request.host == "service1.example.com":
                flow.request.host = "backend1.internal"
                flow.request.port = 8080
            elif flow.request.host == "service2.example.com":
                flow.request.host = "backend2.internal"
                flow.request.port = 8081

    addons = [
        MultiReverseProxy()
    ]