# Spoken digits for the code step

`0.wav` to `9.wav` are the digits zero to nine, spoken. They were generated once with flite 2.2
(CMU, MIT license), voice `slt`, then trimmed, slowed to 80% and turned into 8 kHz 8-bit mono with sox:

    flite -voice slt -t "seven" -o 7-raw.wav
    sox 7-raw.wav -r 8000 -b 8 -e unsigned-integer -c 1 7.wav \
      silence 1 0.02 1% reverse silence 1 0.02 1% reverse tempo -s 0.8 norm -1

Aegis does not run flite or sox: it joins these clips into a new recording for each code, with
random gaps, loudness and a little noise (`pkg/codestep`).
