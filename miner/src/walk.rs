//! Walking the curve fast. Public points only: no private key is handled in this module.
//!
//! Around a centre `C = k·G` one group covers the keys `k − H … k + H`: every `C ± j·G` is an
//! affine addition with the precomputed `j·G`, and all `H + 1` denominators of a group share one
//! field inversion (Montgomery's trick). The next centre is `C + (2H + 1)·G`, from the same batch.
//!
//! Each point `(x, y)` stands for six keys through the curve's endomorphism and negation:
//! `(x, ±y)`, `(βx, ±y)`, `(β²x, ±y)` belong to `±k`, `±λk`, `±λ²k`. `Variant` records which.

use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::ops::MulByGenerator;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{FieldElement, ProjectivePoint, Scalar};

/// Half the group size: a group covers `2·HALF + 1` consecutive keys.
pub const HALF: usize = 512;
/// `2·HALF + 1`, as a key count (`tests/fast_path.rs` checks that the two agree).
pub const GROUP: u64 = 1025;

/// β: `(βx, y) = λ·(x, y)` on secp256k1.
const BETA: [u8; 32] = [
    0x7a, 0xe9, 0x6a, 0x2b, 0x65, 0x7c, 0x07, 0x10, 0x6e, 0x64, 0x47, 0x9e, 0xac, 0x34, 0x34, 0xe9,
    0x9c, 0xf0, 0x49, 0x75, 0x12, 0xf5, 0x89, 0x95, 0xc1, 0x39, 0x6c, 0x28, 0x71, 0x95, 0x01, 0xee,
];
/// λ, the scalar that matches β.
const LAMBDA: [u8; 32] = [
    0x53, 0x63, 0xad, 0x4c, 0xc0, 0x5c, 0x30, 0xe0, 0xa5, 0x26, 0x1c, 0x02, 0x88, 0x12, 0x64, 0x5a,
    0x12, 0x2e, 0x22, 0xea, 0x20, 0x81, 0x66, 0x78, 0xdf, 0x02, 0x96, 0x7c, 0x1b, 0x23, 0xbd, 0x72,
];

pub fn beta() -> FieldElement {
    Option::from(FieldElement::from_bytes(&BETA.into())).unwrap_or_default()
}

pub fn lambda() -> Scalar {
    Option::from(Scalar::from_repr(LAMBDA.into())).unwrap_or_default()
}

/// An affine point as two field elements (magnitude 1).
#[derive(Clone, Copy, Debug)]
pub struct Point {
    pub x: FieldElement,
    pub y: FieldElement,
}

impl Point {
    /// None for the identity, which has no affine coordinates.
    pub fn from_projective(point: &ProjectivePoint) -> Option<Self> {
        let encoded = point.to_affine().to_encoded_point(false);
        let x = Option::from(FieldElement::from_bytes(encoded.x()?))?;
        let y = Option::from(FieldElement::from_bytes(encoded.y()?))?;
        Some(Point { x, y })
    }
}

/// `j·G` for `j = 1 … HALF`, and the step `(2·HALF + 1)·G`. Shared by all threads.
#[derive(Debug)]
pub struct Table {
    multiples: Vec<Point>,
    step: Point,
}

impl Table {
    pub fn new() -> Option<Self> {
        let mut multiples = Vec::with_capacity(HALF);
        let mut current = ProjectivePoint::GENERATOR;
        for _ in 0..HALF {
            multiples.push(Point::from_projective(&current)?);
            current += ProjectivePoint::GENERATOR;
        }
        let step =
            Point::from_projective(&ProjectivePoint::mul_by_generator(&Scalar::from(GROUP)))?;
        Some(Table { multiples, step })
    }
}

/// `x` and `y` of `a + b` given `1 / (b.x − a.x)`.
fn add_with_inverse(a: &Point, b: &Point, inverse: &FieldElement) -> Point {
    let slope = (b.y + a.y.negate(1)).normalize_weak() * inverse;
    let x = (slope.square() + a.x.negate(1) + b.x.negate(1)).normalize_weak();
    let y = ((a.x + x.negate(1)).normalize_weak() * slope + a.y.negate(1)).normalize_weak();
    Point { x, y }
}

/// One group around `centre`. `visit(offset, point)` sees `centre + offset·G` for every offset in
/// `−HALF ..= HALF`; it returns false to stop early. Returns the next centre, or None when a
/// denominator is zero (the centre is `±j·G`: probability 2⁻²⁴⁰; the caller starts afresh).
pub fn group(
    table: &Table,
    centre: &Point,
    scratch: &mut Vec<FieldElement>,
    mut visit: impl FnMut(i64, &Point) -> bool,
) -> Option<Option<Point>> {
    // Denominators: x(j·G) − x(C) for every j, then x(step) − x(C).
    scratch.clear();
    let minus_x = centre.x.negate(1);
    scratch.extend(
        table
            .multiples
            .iter()
            .map(|m| (m.x + minus_x).normalize_weak()),
    );
    scratch.push((table.step.x + minus_x).normalize_weak());
    let inverses = batch_invert(scratch)?;
    if !visit(0, centre) {
        return Some(None);
    }
    for ((index, multiple), inverse) in table.multiples.iter().enumerate().zip(&inverses) {
        let offset = i64::try_from(index).ok()? + 1;
        if !visit(offset, &add_with_inverse(centre, multiple, inverse)) {
            return Some(None);
        }
        let negated = Point {
            x: multiple.x,
            y: multiple.y.negate(1).normalize_weak(),
        };
        if !visit(-offset, &add_with_inverse(centre, &negated, inverse)) {
            return Some(None);
        }
    }
    let last = inverses.last()?;
    Some(Some(add_with_inverse(centre, &table.step, last)))
}

/// Montgomery's trick: all inverses for one field inversion. None if any value is zero.
fn batch_invert(values: &[FieldElement]) -> Option<Vec<FieldElement>> {
    let mut prefix = Vec::with_capacity(values.len());
    let mut running = FieldElement::ONE;
    for value in values {
        prefix.push(running);
        running *= value;
    }
    let mut inverse: FieldElement = Option::from(running.invert())?;
    let mut out = vec![FieldElement::ZERO; values.len()];
    for ((slot, value), before) in out.iter_mut().zip(values).zip(&prefix).rev() {
        *slot = inverse * before;
        inverse *= value;
    }
    Some(out)
}

/// Which of the six keys of a point: power of λ (0, 1, 2) and the sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Variant {
    pub lambda_power: u8,
    pub negated: bool,
}

impl Variant {
    pub const ALL: [Variant; 6] = [
        Variant {
            lambda_power: 0,
            negated: false,
        },
        Variant {
            lambda_power: 0,
            negated: true,
        },
        Variant {
            lambda_power: 1,
            negated: false,
        },
        Variant {
            lambda_power: 1,
            negated: true,
        },
        Variant {
            lambda_power: 2,
            negated: false,
        },
        Variant {
            lambda_power: 2,
            negated: true,
        },
    ];

    /// The private key of this variant of the point whose key is `key`.
    pub fn apply(self, key: &Scalar) -> Scalar {
        let lambda = lambda();
        let scaled = match self.lambda_power {
            0 => *key,
            1 => *key * lambda,
            _ => *key * lambda * lambda,
        };
        if self.negated { -scaled } else { scaled }
    }
}

/// The three x coordinates of a point's variants: x, βx, β²x (normalised), and its y.
#[derive(Debug)]
pub struct Expanded {
    pub xs: [[u8; 32]; 3],
    pub y: FieldElement,
    pub y_is_odd: bool,
}

pub fn expand(point: &Point, beta: &FieldElement) -> Expanded {
    let x1 = (point.x * beta).normalize();
    let x2 = (x1 * beta).normalize();
    let y = point.y.normalize();
    Expanded {
        xs: [
            point.x.normalize().to_bytes().into(),
            x1.to_bytes().into(),
            x2.to_bytes().into(),
        ],
        y,
        y_is_odd: y.is_odd().into(),
    }
}

impl Expanded {
    /// y of a variant as bytes (only the Ethereum-style formats need it).
    pub fn y_bytes(&self, variant: Variant) -> [u8; 32] {
        if variant.negated {
            self.y.negate(1).normalize().to_bytes().into()
        } else {
            self.y.to_bytes().into()
        }
    }

    pub fn y_is_odd(&self, variant: Variant) -> bool {
        self.y_is_odd != variant.negated
    }

    pub fn x(&self, variant: Variant) -> &[u8; 32] {
        let [plain, once, twice] = &self.xs;
        match variant.lambda_power {
            0 => plain,
            1 => once,
            _ => twice,
        }
    }
}
