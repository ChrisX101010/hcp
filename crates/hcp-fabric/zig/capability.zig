//! Allocation-free, read-only HCP v1 capability projection for small hosts.
//! Accepting a well-formed advertisement never authenticates or grants access.
const Frame = [73]u8;
const Summary = [17]u8;

fn word(b: *const Frame, i: usize) u32 {
    return (@as(u32, b[i]) << 24) | (@as(u32, b[i + 1]) << 16) |
        (@as(u32, b[i + 2]) << 8) | @as(u32, b[i + 3]);
}

pub fn project(data: []const u8) ?Summary {
    if (data.len != 73) return null;
    const b: *const Frame = data[0..73];
    if (b[0] != 0 or b[1] != 1 or b[2] != 1 or b[3] != 0) return null;
    switch (b[36]) {
        1, 2, 3, 255 => {},
        else => return null,
    }
    for (0..3) |i| {
        if (word(b, 49 + 4 * i) > word(b, 37 + 4 * i)) return null;
    }
    var result: Summary = undefined;
    result[0] = b[36];
    @memcpy(result[1..9], b[65..73]);
    @memcpy(result[9..13], b[49..53]);
    @memcpy(result[13..17], b[61..65]);
    return result;
}

// Caller provides readable and writable buffers of the declared lengths.
// Failure does not write anything. Consume output only on a return value of 1.
export fn hcp_capability_v1(input: ?[*]const u8, n: usize, output: ?[*]u8, capacity: usize) u8 {
    if (n != 73 or capacity != 17) return 0;
    const src = input orelse return 0;
    const dst = output orelse return 0;
    const result = project(src[0..73]) orelse return 0;
    @memcpy(dst[0..17], &result);
    return 1;
}
