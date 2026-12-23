"""
Mission analysis for the STF-1 mission (NASA IV&V and West Virginia University): how many passes a day over Wallops, and how long?

GMAT plug-in (NASA's General Mission Analysis Tool, github.com/nasa/GMAT): for the reference mission
(STF-1 over Wallops) the passes can come from a GMAT run in place of the built-in model.
  - write_gmat_script() writes a GMAT script from a real two-line element set (TLE) of the satellite.
  - run_gmat() runs it with GMAT's console program, if GMAT is installed (set GMAT_HOME).
  - read_gmat_contacts() reads the contact report that GMAT writes.
  - reference_passes() uses the GMAT report when one is found, and the built-in model otherwise.
    PASS_SOURCE says which one was used. Set USE_GMAT=0 to force the built-in model.
The built-in model stays as a cross-check of the GMAT run and as the fallback when no GMAT report is found.
What GMAT is and is not: it is NASA's orbit propagation tool, with a fuller force model (gravity
field, drag) than the model below. It is not a source of mission DATA: the orbit comes from the TLE
and the station and radio from the mission's own papers.

For a circular low Earth orbit and a ground station, this script propagates the orbit for some
weeks and lists every pass above a minimum elevation. It reports passes per day, pass durations,
contact time per day and the longest gap between passes. triple_kem_us.py imports this file and takes
its passes per day and its pass durations from reference_passes(), so all scripts use the same passes.

Model (enough for pass statistics, not for operations):
  - circular orbit, with the secular J2 effects (drift of the orbital plane and of the period)
  - spherical, uniformly rotating Earth; no drag, no terrain mask other than the minimum elevation
  - the result is averaged over many days, so the starting position of the satellite does not matter

Run:  python mission_analysis.py
Needs: numpy
"""
import datetime as _dt
import os
import re
import subprocess
import numpy as np

# ------------------------------------------------------------------ mission specification
# Every value has a source; values that are NOT published are marked ASSUMED.
# STF-1 (Simulation-to-Flight 1, WVU / NASA IV&V, cFS flight software, launched Dec 2018 on ELaNa-19)
#   orbit 494 x 512 km, 85.03 deg            space.skyrocket.de/doc_sdat/stf-1.htm  -> circular at 503 km
#   ground station: Wallops 18 m UHF          STF-1 white paper (stf1.com); NASA retired this UHF service on 30 Sep 2023
ALT_KM = 503.0              # STF-1
MIN_ELEV_DEG = 10.0         # ASSUMED: the mission does not publish its minimum elevation
DAYS = 60                   # days simulated
STEP_S = 2.0                # time step
MIN_PASS_S = 120.0          # passes shorter than this are counted separately as "short"

ORBITS = {"STF-1, 85.03 deg": 85.03}            # inclination in degrees (at ALT_KM)
STATIONS = {"Wallops, 37.9 N": (37.94, -75.47)}  # (latitude, longitude) in degrees
REFERENCE = ("STF-1, 85.03 deg", "Wallops, 37.9 N")      # the orbit and station of the mission
MISSION_LABEL = "STF-1 (503 km, 85.03 deg) over Wallops, elevation >= 10 deg (assumed)"   # for figure footnotes


# ------------------------------------------------------------------ GMAT plug-in
# STF-1 (NORAD 43852), element set of 27 Feb 2019 15:01:45 UTC, routine operations (from Space-Track).
STF1_TLE = ("1 43852U 18104D   19058.62621316  .00000041  00000-0  00000+0 0  9990",
            "2 43852  85.0323 129.9571 0016458  39.4093 320.8362 15.20361091 11139")
GMAT_HOME = os.path.expanduser(os.environ.get("GMAT_HOME", "~/GMAT-R2026a"))
GMAT_SCRIPT = "STF1_Wallops_passes.script"
GMAT_CONTACTS = "STF1_Wallops_contacts.txt"
USE_GMAT = os.environ.get("USE_GMAT", "1") != "0"
PASS_SOURCE = "built-in model (circular orbit with J2)"     # reference_passes() updates this


def tle_elements(line1, line2):
    """epoch and elements from a TLE: (datetime UTC, a km, e, i deg, RAAN deg, argument of perigee deg, true anomaly deg).
    A TLE holds MEAN elements in the TEME frame. They are used as the starting orbit as they are:
    good for pass statistics (passes a day, durations, gaps), not for the clock time of a real pass."""
    yy, doy = int(line1[18:20]), float(line1[20:32])
    epoch = _dt.datetime(2000 + yy if yy < 57 else 1900 + yy, 1, 1) + _dt.timedelta(days=doy - 1)
    inc, raan = float(line2[8:16]), float(line2[17:25])
    ecc, argp, mean_an = float("0." + line2[26:33]), float(line2[34:42]), float(line2[43:51])
    n = float(line2[52:63]) * 2 * np.pi / 86400                         # mean motion, rad/s
    a1, k2, ci = (MU / n ** 2) ** (1 / 3), 0.5 * J2 * RE ** 2, np.cos(np.radians(inc))
    d1 = 1.5 * k2 * (3 * ci ** 2 - 1) / (a1 ** 2 * (1 - ecc ** 2) ** 1.5)
    a0 = a1 * (1 - d1 / 3 - d1 ** 2 - 134 / 81 * d1 ** 3)
    d0 = 1.5 * k2 * (3 * ci ** 2 - 1) / (a0 ** 2 * (1 - ecc ** 2) ** 1.5)
    a = (MU / (n / (1 + d0)) ** 2) ** (1 / 3)                           # the TLE mean motion includes a J2 term: remove it
    m = np.radians(mean_an); big_e = m
    for _ in range(30):
        big_e = m + ecc * np.sin(big_e)
    ta = np.degrees(2 * np.arctan2(np.sqrt(1 + ecc) * np.sin(big_e / 2), np.sqrt(1 - ecc) * np.cos(big_e / 2))) % 360
    return epoch, float(a), ecc, inc, raan, argp, float(ta)


def write_gmat_script(path=GMAT_SCRIPT, tle=STF1_TLE, station=None, min_elev_deg=None, days=None, contacts=None):
    """write a GMAT script that propagates the satellite of `tle` and reports its passes over `station`"""
    station = station or STATIONS[REFERENCE[1]]
    min_elev_deg = MIN_ELEV_DEG if min_elev_deg is None else min_elev_deg
    days = DAYS if days is None else days
    contacts = os.path.abspath(contacts or GMAT_CONTACTS)               # absolute: GMAT otherwise writes into its own output folder
    epoch, a, ecc, inc, raan, argp, ta = tle_elements(*tle)
    stamp = epoch.strftime("%d %b %Y %H:%M:%S.") + f"{epoch.microsecond // 1000:03d}"
    text = f"""% Written by mission_analysis.write_gmat_script(). Starting orbit from this TLE (mean elements, used as they are):
%   {tle[0]}
%   {tle[1]}
Create Spacecraft Sat;
Sat.DateFormat = UTCGregorian;
Sat.Epoch = '{stamp}';
Sat.CoordinateSystem = EarthMJ2000Eq;
Sat.DisplayStateType = Keplerian;
Sat.SMA = {a:.3f};
Sat.ECC = {ecc:.7f};
Sat.INC = {inc:.4f};
Sat.RAAN = {raan:.4f};
Sat.AOP = {argp:.4f};
Sat.TA = {ta:.3f};
Sat.DryMass = 3.01;      % kg (ELaNa-19 orbital debris assessment; the proposal's mass budget is 3.245 kg)
Sat.Cd = 2.2;            % ASSUMED
Sat.DragArea = 0.039;    % m^2, ASSUMED: mean projected area of a tumbling 3U
Sat.Cr = 1.8;            % ASSUMED
Sat.SRPArea = 0.039;     % m^2, ASSUMED

Create GroundStation Station;
Station.CentralBody = Earth;
Station.StateType = Spherical;
Station.HorizonReference = Ellipsoid;
Station.Location1 = {station[0]:.4f};
Station.Location2 = {station[1] % 360:.4f};
Station.Location3 = 0.0;
Station.MinimumElevationAngle = {min_elev_deg:g};

Create ForceModel FM;
FM.CentralBody = Earth;
FM.PrimaryBodies = {{Earth}};
FM.GravityField.Earth.Degree = 10;
FM.GravityField.Earth.Order = 10;
FM.GravityField.Earth.PotentialFile = 'JGM2.cof';
FM.Drag.AtmosphereModel = JacchiaRoberts;
FM.Drag.F107 = 70;       % ASSUMED: solar minimum
FM.Drag.F107A = 70;
FM.Drag.MagneticIndex = 3;
FM.SRP = Off;
FM.ErrorControl = RSSStep;

Create Propagator Prop;
Prop.FM = FM;
Prop.Type = RungeKutta89;
Prop.InitialStepSize = 30;
Prop.Accuracy = 1e-11;
Prop.MinStep = 0.001;
Prop.MaxStep = 60;

Create ContactLocator Passes;
Passes.Target = Sat;
Passes.Observers = {{Station}};
Passes.Filename = '{contacts}';
Passes.InputEpochFormat = UTCGregorian;
Passes.UseLightTimeDelay = false;
Passes.UseStellarAberration = false;
Passes.WriteReport = true;
Passes.RunMode = Automatic;
Passes.UseEntireInterval = true;
Passes.StepSize = 10;

BeginMissionSequence;
Propagate Prop(Sat) {{Sat.ElapsedDays = {days:g}}};
"""
    open(path, "w").write(text)
    return path


def run_gmat(script=GMAT_SCRIPT):
    """run a GMAT script with GMAT's console program. NOT TESTED by the author of this function
    (no GMAT at hand): the program name and its --run option may differ between GMAT versions.
    Opening the script in the GMAT window and pressing Run gives the same report."""
    for name in ("GmatConsole", "GmatConsole-R2026a", "GMAT-R2026a_Console"):
        exe = os.path.join(GMAT_HOME, "bin", name)
        if os.path.exists(exe):
            subprocess.run([exe, "--run", os.path.abspath(script)], cwd=os.path.join(GMAT_HOME, "bin"), check=True)
            return True
    return False


def find_gmat_contacts():
    """the GMAT contact report, if there is one: next to this file, in the working folder, or in GMAT's output folder"""
    here = os.path.dirname(os.path.abspath(__file__))
    for folder in (os.environ.get("GMAT_CONTACTS_DIR", ""), os.getcwd(), here, os.path.join(GMAT_HOME, "output")):
        path = os.path.join(folder, GMAT_CONTACTS) if folder else ""
        if path and os.path.exists(path):
            return path
    return None


def read_gmat_contacts(path):
    """(start times in s from the first pass, durations in s) from a GMAT ContactLocator report"""
    row = re.compile(r"\s*(\d\d \w{3} \d{4} [\d:.]+)\s+(\d\d \w{3} \d{4} [\d:.]+)\s+([\d.]+)")
    when = lambda text: _dt.datetime.strptime(text, "%d %b %Y %H:%M:%S.%f")
    rows = [(when(m[1]), float(m[3])) for m in map(row.match, open(path)) if m]
    assert rows, f"no passes found in {path}"
    return np.array([(t - rows[0][0]).total_seconds() for t, _ in rows]), np.array([d for _, d in rows])


# ------------------------------------------------------------------ constants
MU = 398600.4418            # km^3/s^2
RE = 6378.137               # km
J2 = 1.08263e-3
W_EARTH = 7.2921159e-5      # rad/s
SSO_RATE = 2 * np.pi / (365.2422 * 86400)      # rad/s: one turn of the orbital plane per year


def orbit_rates(alt_km, inc_deg):
    """(inclination in rad, drift of the orbital plane, angular rate along the orbit), with J2"""
    a = RE + alt_km
    n = np.sqrt(MU / a ** 3)
    k = 1.5 * n * J2 * (RE / a) ** 2
    if inc_deg is None:                                     # sun-synchronous: the plane follows the Sun
        inc = np.arccos(-SSO_RATE / k)
    else:
        inc = np.radians(inc_deg)
    raan_rate = -k * np.cos(inc)
    u_rate = n + k * (3 - 4 * np.sin(inc) ** 2)             # mean motion plus drift of the argument of latitude
    return inc, raan_rate, u_rate


def passes(alt_km, inc_deg, lat_deg, lon_deg, min_elev_deg=MIN_ELEV_DEG, days=DAYS, step=STEP_S):
    """start times and durations (s) of all passes above the minimum elevation"""
    inc, raan_rate, u_rate = orbit_rates(alt_km, inc_deg)
    a = RE + alt_km
    t = np.arange(0, days * 86400, step)
    u, raan = u_rate * t, raan_rate * t
    sat = a * np.array([np.cos(raan) * np.cos(u) - np.sin(raan) * np.sin(u) * np.cos(inc),
                        np.sin(raan) * np.cos(u) + np.cos(raan) * np.sin(u) * np.cos(inc),
                        np.sin(u) * np.sin(inc)])
    lat, lon = np.radians(lat_deg), np.radians(lon_deg) + W_EARTH * t
    up = np.array([np.cos(lat) * np.cos(lon), np.cos(lat) * np.sin(lon), np.full_like(t, np.sin(lat))])
    rel = sat - RE * up
    elev = np.degrees(np.arcsin((rel * up).sum(0) / np.linalg.norm(rel, axis=0)))
    d = elev - min_elev_deg
    rise = np.flatnonzero((d[:-1] < 0) & (d[1:] >= 0))
    fall = np.flatnonzero((d[:-1] >= 0) & (d[1:] < 0))
    cross = lambda i: t[i] + step * d[i] / (d[i] - d[i + 1])        # linear interpolation of the crossing
    if len(fall) and len(rise) and fall[0] < rise[0]:
        fall = fall[1:]                                             # drop a pass already under way at the start
    m = min(len(rise), len(fall))
    start, end = cross(rise[:m]), cross(fall[:m])
    return start, end - start


def summary(start, dur, days=DAYS):
    long = dur >= MIN_PASS_S
    gaps = np.diff(start) - dur[:-1]
    return dict(per_day=len(dur) / days, long_per_day=long.sum() / days, mean=dur.mean(), median=np.median(dur),
                longest=dur.max(), contact_per_day=dur.sum() / days, longest_gap_h=gaps.max() / 3600)


def long_passes(dur):
    """the passes of at least MIN_PASS_S (2 min): the ones an operator would plan a key update in"""
    return dur[dur >= MIN_PASS_S]


def reference_passes(alt_km=ALT_KM, min_elev_deg=MIN_ELEV_DEG):
    """(passes per day, durations in s of every pass) for the reference orbit and station.
    From a GMAT contact report if one is found (and the orbit and minimum elevation asked for are
    the reference ones, which is what the report was made for); from the built-in model otherwise."""
    global PASS_SOURCE
    path = find_gmat_contacts() if USE_GMAT and alt_km == ALT_KM and min_elev_deg == MIN_ELEV_DEG else None
    if path:
        _, dur = read_gmat_contacts(path)
        PASS_SOURCE = f"GMAT contact report {os.path.basename(path)} (TLE of {tle_elements(*STF1_TLE)[0]:%d %b %Y}, gravity 10x10, drag)"
        return len(dur) / DAYS, dur
    PASS_SOURCE = "built-in model (circular orbit with J2)"
    lat, lon = STATIONS[REFERENCE[1]]
    _, dur = passes(alt_km, ORBITS[REFERENCE[0]], lat, lon, min_elev_deg)
    return len(dur) / DAYS, dur


def gmat_report():
    """the reference mission from GMAT next to the built-in model"""
    path = find_gmat_contacts()
    if not path:
        return [f"No GMAT contact report ({GMAT_CONTACTS}) found: write_gmat_script() makes the script; run it in GMAT.", ""]
    lat, lon = STATIONS[REFERENCE[1]]
    lines = [f"Reference mission ({REFERENCE[0]} at {ALT_KM:g} km over {REFERENCE[1]}): GMAT against the built-in model",
             f"    {'':28s}{'passes/day':>11s}{'long/day':>10s}{'mean':>8s}{'median':>8s}{'longest':>9s}{'contact/day':>13s}{'longest gap':>13s}"]
    for name, (start, dur) in (("GMAT (gravity 10x10, drag)", read_gmat_contacts(path)),
                               ("built-in (J2 only)", passes(ALT_KM, ORBITS[REFERENCE[0]], lat, lon))):
        r = summary(start, dur)
        lines.append(f"    {name:28s}{r['per_day']:11.2f}{r['long_per_day']:10.2f}{r['mean']:7.0f}s{r['median']:7.0f}s"
                     f"{r['longest']:8.0f}s{r['contact_per_day'] / 60:10.1f} min{r['longest_gap_h']:11.1f} h")
    return lines + [""]


def main():
    write_gmat_script()
    if os.environ.get("RUN_GMAT") == "1":
        print("GMAT run:", "done" if run_gmat() else f"GMAT console program not found under {GMAT_HOME}/bin")
    text = "\n".join(gmat_report())
    print(text)
    open("mission_analysis.txt", "w").write(text + "\n")


if __name__ == "__main__":
    main()
