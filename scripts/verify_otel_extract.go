// Direct verification of go.opentelemetry.io/ebpf-profiler@v0.0.202649
// elfunwindinfo.Extract() on onnxruntime_pybind11_state.cpython-311-x86_64-linux-gnu.so.
//
// Run inside a read-only container:
//   cp "$SO" /tmp/target.so
//   docker run --rm -v "/tmp/target.so:/target.so:ro" -v "$PWD/scripts/verify_otel_extract.go:/main.go:ro" golang:latest bash -c \
//     'mkdir -p /tmp/check && cd /tmp/check && cp /main.go . && go mod init check && go get go.opentelemetry.io/ebpf-profiler@v0.0.202649 && go mod tidy && go run .'
//   rm -f /tmp/target.so
package main

import (
	"fmt"
	"os"

	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
)

func main() {
	intervals, err := elfunwindinfo.Extract(os.DirFS("/"), "target.so")
	if err != nil {
		panic(err)
	}
	intervals.Sort()
	fmt.Printf("Total BasicBlocks extracted by v0.0.202649: %d (NumDeltas=%d, MinimumGap=%d)\n\n",
		len(intervals.Blocks), intervals.NumDeltas, sdtypes.MinimumGap)

	for _, pc := range []uint64{0x0917aa4, 0x191f185, 0x1920481, 0x191e710, 0x191cbc0} {
		bb := intervals.Find(pc)
		if bb != nil {
			fmt.Printf("PC 0x%07x -> FOUND BasicBlock [0x%x..0x%x) (%d deltas) first=%+v\n",
				pc, bb.Start, bb.End, len(bb.Deltas), bb.Deltas[0])
			continue
		}

		var prev, next *sdtypes.BasicBlock
		for i, b := range intervals.Blocks {
			if b.Start > pc {
				next = b
				if i > 0 {
					prev = intervals.Blocks[i-1]
				}
				break
			}
		}
		gap := next.Start - prev.End
		insertsInvalid := prev.End+sdtypes.MinimumGap < next.Start
		fmt.Printf(
			"PC 0x%07x -> NIL | prev=[0x%x..0x%x) next=[0x%x..0x%x) | gap=%d > MinimumGap(%d) => insertInvalid=%v | pages 0x%x..0x%x (PC page=0x%x)\n",
			pc, prev.Start, prev.End, next.Start, next.End,
			gap, sdtypes.MinimumGap, insertsInvalid,
			prev.End>>16, next.Start>>16, pc>>16,
		)
	}
}
