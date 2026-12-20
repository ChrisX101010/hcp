`timescale 1ns/1ps
`default_nettype none

// Read-only HCP v1 FabricCapability decoder. Sample one byte per valid edge.
// start accompanies byte 0, last accompanies byte 72. Ignore unframed bytes.
// A nested start ends the old frame with an error and consumes that byte.
// done marks one result. accepted means well-formed data only.
module hcp_capability (
    input  wire        clk,
    input  wire        rst,
    input  wire        valid,
    input  wire        start,
    input  wire        last,
    input  wire [7:0]  data,
    output reg         done,
    output reg         accepted,
    output reg  [7:0]  fabric_class,
    output reg  [63:0] epoch,
    output reg  [31:0] free_luts,
    output reg  [31:0] max_image_bytes
);
    reg active, bad;
    reg [6:0] offset, age;
    reg [7:0] class_buf;
    reg [31:0] total_luts, total_ffs, total_brams;
    reg [31:0] free_buf, image_buf;

    // The last three bytes plus data form a big-endian word. Retain seven
    // bytes so that the final byte can complete the full epoch on its edge.
    reg [55:0] history;
    wire [31:0] word_in = {history[23:0], data};

    always @(posedge clk) begin
        // Neither partial fields nor a previous result are observable.
        done            <= 1'b0;
        accepted        <= 1'b0;
        fabric_class    <= 8'd0;
        epoch           <= 64'd0;
        free_luts       <= 32'd0;
        max_image_bytes <= 32'd0;

        if (rst) begin
            active      <= 1'b0;
            bad         <= 1'b0;
            offset      <= 7'd0;
            age         <= 7'd0;
            class_buf   <= 8'd0;
            total_luts  <= 32'd0;
            total_ffs   <= 32'd0;
            total_brams <= 32'd0;
            free_buf    <= 32'd0;
            image_buf   <= 32'd0;
            history     <= 56'd0;
        end else if (!active) begin
            if (valid && start) begin
                done    <= last;  // One byte is always too short.
                active  <= !last;
                bad     <= (data != 8'h00);
                offset  <= 7'd1;
                age     <= 7'd0;
                history <= 56'd0;
            end
        end else if (age == 7'd127) begin
            // Expire on clock +128 even if the sender trickles bytes.
            active <= 1'b0;
            done   <= 1'b1;
        end else begin
            age <= age + 7'd1;
            if (valid) begin
                // A missing last at byte 72 already proves overlength.
                if (start || last || offset == 7'd72) begin
                    active <= 1'b0;
                    done   <= 1'b1;
                    if (!start && last && offset == 7'd72 && !bad) begin
                        accepted        <= 1'b1;
                        fabric_class    <= class_buf;
                        epoch           <= {history, data};
                        free_luts       <= free_buf;
                        max_image_bytes <= image_buf;
                    end
                end else begin
                    offset  <= offset + 7'd1;
                    history <= {history[47:0], data};
                    case (offset)
                        7'd1, 7'd2: if (data != 8'h01) bad <= 1'b1;
                        7'd3: if (data != 8'h00) bad <= 1'b1;
                        // The node ID in bytes 4..35 is opaque.
                        7'd36: begin
                            class_buf <= data;
                            case (data)
                                8'd1, 8'd2, 8'd3, 8'd255: begin end
                                default: bad <= 1'b1;
                            endcase
                        end
                        7'd40: total_luts  <= word_in;
                        7'd44: total_ffs   <= word_in;
                        7'd48: total_brams <= word_in;
                        7'd52: begin
                            free_buf <= word_in;
                            if (word_in > total_luts) bad <= 1'b1;
                        end
                        7'd56: if (word_in > total_ffs)   bad <= 1'b1;
                        7'd60: if (word_in > total_brams) bad <= 1'b1;
                        7'd64: image_buf <= word_in;
                        default: begin end
                    endcase
                end
            end
        end
    end
endmodule

`default_nettype wire
