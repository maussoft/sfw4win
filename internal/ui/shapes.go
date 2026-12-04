package ui

// The small pictures that sfw4win draws itself: the shield of a pop-up,
// in the colour that tells how much there is to worry about, and the dot
// before a program that waits. They are made here, as pixels, so that
// they are sharp at every size of the screen. No Windows in this file.

// point is a place in a picture of 16 by 16.
type point struct{ x, y float64 }

// shieldOutline is the shield of the icon of sfw4win: the path
// "M8 1 2.5 3v4.5c0 3.2 2.3 6 5.5 7 3.2-1 5.5-3.8 5.5-7V3z", with its
// curves as short lines.
var shieldOutline = func() []point {
	out := []point{{8, 1}, {2.5, 3}, {2.5, 7.5}}
	curve := func(p0, p1, p2, p3 point) {
		const steps = 12
		for i := 1; i <= steps; i++ {
			t := float64(i) / steps
			u := 1 - t
			a, b, c, d := u*u*u, 3*u*u*t, 3*u*t*t, t*t*t
			out = append(out, point{a*p0.x + b*p1.x + c*p2.x + d*p3.x, a*p0.y + b*p1.y + c*p2.y + d*p3.y})
		}
	}
	curve(point{2.5, 7.5}, point{2.5, 10.7}, point{4.8, 13.5}, point{8, 14.5})
	curve(point{8, 14.5}, point{11.2, 13.5}, point{13.5, 10.7}, point{13.5, 7.5})
	return append(out, point{13.5, 3})
}()

// inside reports whether a place is inside an outline.
func inside(outline []point, x, y float64) bool {
	in := false
	for i, j := 0, len(outline)-1; i < len(outline); j, i = i, i+1 {
		a, b := outline[i], outline[j]
		if (a.y > y) != (b.y > y) && x < (b.x-a.x)*(y-a.y)/(b.y-a.y)+a.x {
			in = !in
		}
	}
	return in
}

// picture draws a shape in one colour (0x00BBGGRR, as Windows has its
// colours) on a square of size pixels. It returns the pixels as Windows
// wants them for an icon: blue, green, red and how solid, a row after
// the other. The shape is given for a square of 16 by 16.
func picture(size int, color uint32, in func(x, y float64) bool) []byte {
	const samples = 4 // in each direction, for smooth edges
	out := make([]byte, size*size*4)
	scale := 16 / float64(size)
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			hits := 0
			for sy := 0; sy < samples; sy++ {
				for sx := 0; sx < samples; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/samples) * scale
					y := (float64(py) + (float64(sy)+0.5)/samples) * scale
					if in(x, y) {
						hits++
					}
				}
			}
			i := (py*size + px) * 4
			out[i] = byte(color >> 16)
			out[i+1] = byte(color >> 8)
			out[i+2] = byte(color)
			out[i+3] = byte(hits * 255 / (samples * samples))
		}
	}
	return out
}

// shieldPicture is the shield in a colour.
func shieldPicture(size int, color uint32) []byte {
	return picture(size, color, func(x, y float64) bool { return inside(shieldOutline, x, y) })
}

// dotPicture is a round dot in the middle, half as wide as the picture.
func dotPicture(size int, color uint32) []byte {
	return picture(size, color, func(x, y float64) bool {
		dx, dy := x-8, y-8
		return dx*dx+dy*dy <= 16
	})
}
