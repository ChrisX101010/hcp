module counter_tb;
  reg clk = 0;
  reg rst = 1;
  wire [7:0] count;
  wire counter_correctable;
  wire counter_uncorrectable;
  wire [3:0] counter_syndrome;
  counter_ecc dut (
    .clk(clk), .rst(rst), .count(count),
    .count_err_correctable(counter_correctable),
    .count_err_uncorrectable(counter_uncorrectable), .count_syndrome(counter_syndrome)
  );

  reg [7:0] data_in;
  wire [12:0] codeword;
  reg [12:0] decoder_input;
  wire [7:0] data_out;
  wire correctable;
  wire uncorrectable;
  wire [3:0] syndrome;
  hamming_enc_8 encoder(.data_in(data_in), .encoded_out(codeword));
  hamming_dec_8 decoder(
    .encoded_in(decoder_input), .data_out(data_out), .err_correctable(correctable),
    .err_uncorrectable(uncorrectable), .syndrome(syndrome)
  );

  task tick;
    #5 clk = 1;
    #1;
    clk = 0;
  endtask

  initial begin
    tick();
    if (count !== 0 || counter_correctable !== 0 || counter_uncorrectable !== 0)
      $fatal(1, "counter did not reset");
    rst = 0;
    for (integer step = 1; step <= 256; step = step + 1) begin
      tick();
      if (count !== step[7:0] || counter_correctable !== 0 || counter_uncorrectable !== 0)
        $fatal(1, "counter step %0d produced %h", step, count);
    end
    rst = 1;
    tick();
    if (count !== 0) $fatal(1, "counter did not reset again");

    for (integer word = 0; word < 256; word = word + 1) begin
      data_in = word[7:0];
      #1;
      if (word == 1 && codeword !== 13'h1007) $fatal(1, "known codeword mismatch");
      decoder_input = codeword;
      #1;
      if (data_out !== data_in || correctable !== 0 || uncorrectable !== 0)
        $fatal(1, "clean data %h decoded incorrectly", data_in);
      for (integer first_bit = 0; first_bit < 13; first_bit = first_bit + 1) begin
        decoder_input = codeword ^ (13'b1 << first_bit);
        #1;
        if (data_out !== data_in || correctable !== 1 || uncorrectable !== 0)
          $fatal(1, "single bit %0d of %h decoded incorrectly", first_bit, data_in);
        for (integer second_bit = first_bit + 1; second_bit < 13; second_bit = second_bit + 1) begin
          decoder_input = codeword ^ (13'b1 << first_bit) ^ (13'b1 << second_bit);
          #1;
          if (correctable !== 0 || uncorrectable !== 1)
            $fatal(1, "double bits %0d %0d of %h not detected", first_bit, second_bit, data_in);
        end
      end
    end
    $display("HCP_COUNTER_ECC=PASS");
    $finish;
  end
endmodule
