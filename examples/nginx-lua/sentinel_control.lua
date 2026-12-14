-- Private OpenResty adapter for the Sentinel webhook payload.
-- Set `env SENTINEL_CONTROL_TOKEN;` in nginx.conf and pass it to workers.
local cjson = require "cjson.safe"
if ngx.req.get_method() ~= "POST" then
    return ngx.exit(ngx.HTTP_METHOD_NOT_ALLOWED)
end

local expected = os.getenv("SENTINEL_CONTROL_TOKEN")
local supplied = ngx.var.http_authorization
if not expected or supplied ~= ("Bearer " .. expected) then
    return ngx.exit(ngx.HTTP_UNAUTHORIZED)
end

ngx.req.read_body()
local payload = cjson.decode(ngx.req.get_body_data() or "")
if not payload or payload.action ~= "block" or type(payload.address) ~= "string" then
    return ngx.exit(ngx.HTTP_BAD_REQUEST)
end

-- Restrict this sample to IPv4 literals; add IPv6 validation before extending it.
if not ngx.re.match(payload.address, [[^\d{1,3}(\.\d{1,3}){3}$]], "jo") then
    return ngx.exit(ngx.HTTP_BAD_REQUEST)
end
local blocked = ngx.shared.sentinel_blocked
if not blocked then return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE) end
local ttl = tonumber(ngx.var.sentinel_block_ttl) or 900
local ok, err = blocked:set(payload.address, true, ttl)
if not ok then
    ngx.log(ngx.ERR, "sentinel shared dict write failed: ", err)
    return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
end
return ngx.exit(ngx.HTTP_NO_CONTENT)
