-- OpenResty access hook. Add `lua_shared_dict sentinel_blocked 10m;` in http {}.
local blocked = ngx.shared.sentinel_blocked
local ip = ngx.var.remote_addr
if blocked and ip and blocked:get(ip) then
    return ngx.exit(ngx.HTTP_FORBIDDEN)
end
