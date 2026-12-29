# Draws icon.ico and icon.png (for macOS), the app's icon: a parcel. Run it only to change the icon: pwsh icon.ps1
Add-Type -AssemblyName System.Drawing

# Mac icons have an empty margin; the others fill the picture.
function New-Picture([int]$Size, [double]$Margin = 0) {
    $bitmap = [System.Drawing.Bitmap]::new($Size, $Size)
    $g = [System.Drawing.Graphics]::FromImage($bitmap)
    $g.SmoothingMode = 'AntiAlias'
    $g.PixelOffsetMode = 'HighQuality'
    $g.TranslateTransform($Margin, $Margin)
    $g.ScaleTransform(($Size - 2 * $Margin) / 32, ($Size - 2 * $Margin) / 32)
    $brush = { param($hex) [System.Drawing.SolidBrush]::new([System.Drawing.ColorTranslator]::FromHtml($hex)) }

    # Background with round corners.
    $path = [System.Drawing.Drawing2D.GraphicsPath]::new()
    foreach ($corner in @(0, 0, 180), @(20, 0, 270), @(20, 20, 0), @(0, 20, 90)) {
        $path.AddArc($corner[0], $corner[1], 12, 12, $corner[2], 90)
    }
    $path.CloseFigure()
    $g.FillPath((& $brush '#1F5673'), $path)

    # Parcel: body, lid and tape.
    $g.FillRectangle((& $brush '#E8B45A'), 7, 13, 18, 12)
    $g.FillRectangle((& $brush '#F6D08A'), 5, 7, 22, 6)
    $g.FillRectangle((& $brush '#FFFFFF'), 14, 7, 4, 11)
    $g.Dispose()

    $png = [System.IO.MemoryStream]::new()
    $bitmap.Save($png, [System.Drawing.Imaging.ImageFormat]::Png)
    $bitmap.Dispose()
    , $png.ToArray()
}

$sizes = 16, 20, 24, 32, 40, 48, 64, 256
$pictures = foreach ($size in $sizes) { , (New-Picture $size) }

$file = [System.IO.MemoryStream]::new()
$out = [System.IO.BinaryWriter]::new($file)
$out.Write([uint16]0); $out.Write([uint16]1); $out.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $side = [byte]($sizes[$i] % 256)   # 0 stands for 256
    $out.Write($side); $out.Write($side); $out.Write([uint16]0)
    $out.Write([uint16]1); $out.Write([uint16]32)
    $out.Write([uint32]$pictures[$i].Length); $out.Write([uint32]$offset)
    $offset += $pictures[$i].Length
}
foreach ($picture in $pictures) { $out.Write([byte[]]$picture) }
[System.IO.File]::WriteAllBytes((Join-Path $PSScriptRoot 'icon.ico'), $file.ToArray())

[System.IO.File]::WriteAllBytes((Join-Path $PSScriptRoot 'icon.png'), (New-Picture 1024 100))
