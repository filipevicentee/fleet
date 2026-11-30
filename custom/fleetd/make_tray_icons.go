//go:build ignore

// CUSTOM: trayapp. Turns custom/fleetd/tray-icon.png into the icon files the tray app embeds.
// Run from the repository root after changing the image:
//
//	go run custom/fleetd/make_tray_icons.go
package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"log"
	"os"

	"golang.org/x/image/draw"
)

const (
	source  = "custom/fleetd/tray-icon.png"
	icoFile = "orbit/cmd/desktop/custom_tray.ico"
	pngFile = "orbit/cmd/desktop/custom_tray.png"
	// macOS shows the menu bar icon at 16 points, so 64 pixels covers Retina screens.
	pngSize = 64
)

// Sizes Windows picks from for the tray (16 to 32 depending on display scaling) and for
// Explorer and Task Manager, which show the same file as the program's icon.
var icoSizes = []int{16, 20, 24, 32, 40, 48, 64, 256}

func main() {
	f, err := os.Open(source)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	src, err := png.Decode(f)
	if err != nil {
		log.Fatal(err)
	}
	mark := cropToMark(src)

	var pngOut bytes.Buffer
	if err := png.Encode(&pngOut, scale(mark, pngSize)); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(pngFile, pngOut.Bytes(), 0o644); err != nil {
		log.Fatal(err)
	}

	images := make([][]byte, len(icoSizes))
	for i, size := range icoSizes {
		img := scale(mark, size)
		if size >= 256 {
			var b bytes.Buffer
			if err := png.Encode(&b, img); err != nil {
				log.Fatal(err)
			}
			images[i] = b.Bytes()
			continue
		}
		images[i] = bitmapEntry(img)
	}
	if err := os.WriteFile(icoFile, ico(icoSizes, images), 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("wrote %s and %s", icoFile, pngFile)
}

// cropToMark cuts the transparent border away and returns a square around what is left,
// so the mark fills the icon at every size.
func cropToMark(src image.Image) image.Image {
	b := src.Bounds()
	box := image.Rectangle{Min: b.Max, Max: b.Min}
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if _, _, _, a := src.At(x, y).RGBA(); a > 0x4000 {
				box = box.Union(image.Rect(x, y, x+1, y+1))
			}
		}
	}
	side := max(box.Dx(), box.Dy())
	square := image.NewNRGBA(image.Rect(0, 0, side, side))
	offset := image.Pt((side-box.Dx())/2, (side-box.Dy())/2)
	draw.Draw(square, box.Sub(box.Min).Add(offset), src, box.Min, draw.Src)
	return square
}

func scale(src image.Image, size int) *image.NRGBA {
	scaled := image.NewRGBA(image.Rect(0, 0, size, size))
	draw.CatmullRom.Scale(scaled, scaled.Bounds(), src, src.Bounds(), draw.Src, nil)
	out := image.NewNRGBA(scaled.Bounds())
	draw.Draw(out, out.Bounds(), scaled, image.Point{}, draw.Src)
	return out
}

// bitmapEntry encodes one icon image the classic way (32-bit bitmap plus a 1-bit mask),
// which every Windows icon loader understands at small sizes.
func bitmapEntry(img *image.NRGBA) []byte {
	size := img.Bounds().Dx()
	var b bytes.Buffer
	header := struct {
		Size          uint32
		Width, Height int32
		Planes, Bits  uint16
		Compression   uint32
		ImageSize     uint32
		XPPM, YPPM    int32
		Used, Needed  uint32
	}{Size: 40, Width: int32(size), Height: int32(size * 2), Planes: 1, Bits: 32, ImageSize: uint32(size * size * 4)}
	_ = binary.Write(&b, binary.LittleEndian, header)

	for y := size - 1; y >= 0; y-- {
		for x := range size {
			c := img.At(x, y).(color.NRGBA)
			b.Write([]byte{c.B, c.G, c.R, c.A})
		}
	}
	rowBytes := (size + 31) / 32 * 4
	for y := size - 1; y >= 0; y-- {
		row := make([]byte, rowBytes)
		for x := range size {
			if img.At(x, y).(color.NRGBA).A == 0 {
				row[x/8] |= 0x80 >> (x % 8)
			}
		}
		b.Write(row)
	}
	return b.Bytes()
}

func ico(sizes []int, images [][]byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, []uint16{0, 1, uint16(len(sizes))})
	offset := 6 + 16*len(sizes)
	for i, size := range sizes {
		b.Write([]byte{byte(size), byte(size), 0, 0}) // 256 wraps to 0, which is how the format writes it
		_ = binary.Write(&b, binary.LittleEndian, []uint16{1, 32})
		_ = binary.Write(&b, binary.LittleEndian, []uint32{uint32(len(images[i])), uint32(offset)})
		offset += len(images[i])
	}
	for _, img := range images {
		b.Write(img)
	}
	return b.Bytes()
}
