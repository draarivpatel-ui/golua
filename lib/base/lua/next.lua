print(pcall(next))
--> ~false\t.*value needed

print(pcall(next, 123))
--> ~false\t.*must be a table

print(pcall(next, {}, "abc"))
--> ~false\t.*invalid key

print(next({}))
--> =nil

-- A loop can remove the items of a table as it goes, including the last one of
-- an array, and sees each key once.
local function clear(t)
    local n = 0
    for k in pairs(t) do
        t[k] = nil
        n = n + 1
    end
    return n, next(t)
end
print(clear{1, 2, 3})
--> =3	nil
print(clear{1, 2, 3, x = 4, y = 5})
--> =5	nil
print(clear{nil, 2, nil, 4, x = 5})
--> =3	nil

-- It can also stop after the last item that it keeps.
do
    local t, n = {1, 2, 3, 4, 5, x = 6}, 0
    for k, v in pairs(t) do
        if k ~= 2 then t[k] = nil end
        n = n + 1
    end
    print(n, next(t))
    --> =6	2	2
end
