package story

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"io"
	"sync"
)

//go:embed glyphs.png
var glyphsPNG []byte

//go:embed glyphs.json
var glyphsJSON []byte

type style struct {
	Up, High int
	Letters  map[string][5]float64 // x, y, width, offset of the start, step
}

// letters are read once, when somebody asks for the first picture.
var letters = sync.OnceValues(func() (*image.Alpha, map[string]style) {
	src, err := png.Decode(bytes.NewReader(glyphsPNG))
	if err != nil {
		panic(err) // built in and covered by a test
	}
	mask := image.NewAlpha(src.Bounds())
	for y := range src.Bounds().Dy() {
		for x := range src.Bounds().Dx() {
			mask.SetAlpha(x, y, color.Alpha{color.GrayModel.Convert(src.At(x, y)).(color.Gray).Y})
		}
	}
	var styles map[string]style
	if err := json.Unmarshal(glyphsJSON, &styles); err != nil {
		panic(err)
	}
	return mask, styles
})

var (
	black = color.RGBA{0x0a, 0x0a, 0x0b, 0xff}
	white = color.RGBA{0xf3, 0xf3, 0xf1, 0xff}
	soft  = color.RGBA{0xa3, 0xa3, 0xa6, 0xff}
	line  = color.RGBA{0x24, 0x24, 0x27, 0xff}
	red   = color.RGBA{0xff, 0x64, 0x50, 0xff}
)

const (
	width, height = 1600, 900
	margin        = 104
	textFrom      = 330
)

type card struct{ *image.RGBA }

func (c card) box(r image.Rectangle, x color.Color) {
	draw.Draw(c, r, image.NewUniform(x), image.Point{}, draw.Src)
}

// write puts text on a baseline and cuts what does not fit before the margin.
func (c card) write(kind, text string, x, base int, ink color.Color) {
	mask, styles := letters()
	s := styles[kind]
	at := float64(x)
	for _, r := range text {
		g, ok := s.Letters[string(r)]
		if !ok {
			g = s.Letters["?"]
		}
		if at+g[4] > width-margin-40 {
			if g, ok = s.Letters["…"]; !ok {
				return
			}
			r = 0
		}
		w, left := int(g[2]), int(g[3])
		to := image.Rect(0, 0, w, s.High).Add(image.Pt(int(at+0.5)-left, base-s.Up))
		draw.DrawMask(c, to, image.NewUniform(ink), image.Point{}, mask, image.Pt(int(g[0]), int(g[1])), draw.Over)
		if r == 0 {
			return
		}
		at += g[4]
	}
}

// Draw writes the picture as PNG, 1600 by 900.
func (s *Story) Draw(w io.Writer) error {
	c := card{image.NewRGBA(image.Rect(0, 0, width, height))}
	c.box(c.Bounds(), black)
	mask, _ := letters()
	draw.DrawMask(c, image.Rect(margin, 84, margin+64, 148), image.NewUniform(white), image.Point{}, mask, image.Point{}, draw.Over)
	c.write("body", "SableWarden", margin+84, 130, white)
	c.write("title", s.Title, margin-4, 288, white)
	const row = 70
	y := 352
	for _, l := range s.Lines {
		if y+row > height-40 {
			break
		}
		ink, clock := color.Color(white), color.Color(soft)
		if l.Caught {
			ink, clock = red, red
		}
		c.box(image.Rect(margin, y, width-margin, y+1), line)
		c.write("time", l.At, margin, y+48, clock)
		c.write("body", l.Text, textFrom, y+49, ink)
		y += row
	}
	return png.Encode(w, c)
}
