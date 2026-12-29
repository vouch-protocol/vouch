//! Sealed amounts that add up (`pacing.commit`) and the device list
//! (`pacing.census`), checked against the Python reference in
//! `vouch/profiles/pacing/_pedersen.py` and `census.py`.
//!
//! The cases below were made by that Python code. To check many more, make a
//! file of random cases with the same shape from Python and run:
//!
//! ```text
//! VOUCH_COMMIT_CASES=/path/commit.json VOUCH_CENSUS_CASES=/path/census.json \
//!     cargo test --release --test interop_census -- --ignored
//! ```

#![cfg(feature = "std")]

use serde_json::{json, Value};
use vouch_core::limits::{rules_json, rules_json_text};

/// Cases from Python: a request and its answer, or a request Python refuses.
const PYTHON_CASES: &str = r#"[
{"request":{"fn":"pacing.commit.aggregate","commitments":["ukHpwwxAS8De2TOQijDj7KRjxNdJfVXIDMBhQxaOP1UeSOnNplOO_kRph2-IuRBWLrpe6lNDtqC-PbQVYTviqOJInZlgeJ6HAimpj7CTt5qRrTLJCSiPVliIXvq3bxJbLjoGXPgvs17A4mNGQ-evazAyx4pxljNoUleYK9ZO9BM8P1jDx8p0NqZU_SPGgn3a1oXCzODkmMFnyjBBdH7F8I5DBks_TrJSvDyHdtmytSiaNEW7OFzj32T2cFyQR4guPaw1Um28DZ1oWAKNaCZlQ2Db2dcyB50716OJdlA7ZBHWVMZhdXZ3J-BgY6BGJL5Ar0j8IJBKLLzMMXH_QpqOkUQ"]},"answer":{"commitment":"ukHpwwxAS8De2TOQijDj7KRjxNdJfVXIDMBhQxaOP1UeSOnNplOO_kRph2-IuRBWLrpe6lNDtqC-PbQVYTviqOJInZlgeJ6HAimpj7CTt5qRrTLJCSiPVliIXvq3bxJbLjoGXPgvs17A4mNGQ-evazAyx4pxljNoUleYK9ZO9BM8P1jDx8p0NqZU_SPGgn3a1oXCzODkmMFnyjBBdH7F8I5DBks_TrJSvDyHdtmytSiaNEW7OFzj32T2cFyQR4guPaw1Um28DZ1oWAKNaCZlQ2Db2dcyB50716OJdlA7ZBHWVMZhdXZ3J-BgY6BGJL5Ar0j8IJBKLLzMMXH_QpqOkUQ"}},
{"request":{"fn":"pacing.commit.commit","magnitude":2922295636,"blinding":"uVQLwjbJxWUV5XoIpRRq9gfHWntYX9eg31wgg_hGactF0yd9qzAEc3ZR0Axt_JhRLmCifzVmlSnux_uCPVxJCQlBRwczRf5rK4B9QV8oCE16SsdPyjt4NesO66p4T3u-GqxAx0PZG4fQKCXyXa_RsaX0sr4Lu6sviJuh1VVeQ-C7B0_z_Kjr01GsKGOiDDge8HjmPEBK9Ss767L04m-S8_Em2Sghy5sw6urztIFfuBc3gCQLHfr_yBoZzRyFM3SBVkw1urxT0cz8-fRv7x6LqILLxTJQuBTGay1x0Jz-Y4ndMvYetXJCpWHQD5DDsZqeHledh0XcxrxBQa_Lvxvh3GQ"},"answer":{"commitment":"uNM_MBYf61LZnTtE3X5uztZeu2Z7E-0hX2hlXM5HAtpDbssg9vnRp7Wqhi0xinzAJUgMJMzV51-GToLq1aAOZmd-IAzILKavvPuSOn-s5zBef7f4rldHkHV-0B-O4qQUNUlk-bDOTAPcdPUO6DwAFgRnviY-LZgdrnmecDeMxcQ2ddMmS6pffR_hSdpyXcy_r_DNOyAAJqTWRbk5YxRJh20XBskxpzXV-tCM84LD3xwQuVAM5OtMrzjrhSN-MSMLZiTBkKQ0g8ITKKkPW9AFdhKN2lHkRQasYWy5hEt569m_zYJIHvJRogj9ucljPe2gPw6T5YRZwjemusO_Su2YW5Q","blinding":"uVQLwjbJxWUV5XoIpRRq9gfHWntYX9eg31wgg_hGactF0yd9qzAEc3ZR0Axt_JhRLmCifzVmlSnux_uCPVxJCQlBRwczRf5rK4B9QV8oCE16SsdPyjt4NesO66p4T3u-GqxAx0PZG4fQKCXyXa_RsaX0sr4Lu6sviJuh1VVeQ-C7B0_z_Kjr01GsKGOiDDge8HjmPEBK9Ss767L04m-S8_Em2Sghy5sw6urztIFfuBc3gCQLHfr_yBoZzRyFM3SBVkw1urxT0cz8-fRv7x6LqILLxTJQuBTGay1x0Jz-Y4ndMvYetXJCpWHQD5DDsZqeHledh0XcxrxBQa_Lvxvh3GQ"}},
{"request":{"fn":"pacing.commit.commit","magnitude":4294967296,"blinding":"uamFGF3wmhH8DFpCeO7vp6qiUjIk7YYZ2Jrt9vS0cmvAVPnwqJqLAvTsSh__1Ld9dYWSZyeJadgWuxvAkW9htQPyJG0pqUN9NtNZqOkdGmk2M2zBf3S4WCW42qrDRvFLZIw2XfuIlcVlHIHcfjKgYEWbSKHZy_fICKpb7GhSg-ed_GxA83xWCsOq0d9JkFUecZdyfUD9jr4O9BWHmIRxwz0mVI5nEqurBN9x2-w8XowB-YqoKHfn9eJxlOTgrBTfmWv-yKXYxqZLwzlg1BcavB1jVVj2rLNMe4xUSiGLDOk-3dOtSSNtAr3IVg3DSaamlrmWPM_47iQuT9Eizpao8gg"},"answer":{"commitment":"uuEfxvxFrz433u9nX9xHazggQ7EnPqrH0mR8Fr6NI83v583Zj27jMCfewJQiK4NdHelyYVjuZAuTVt-6-pgXw_Z1Bpg2fxNHpuo4fmAYI9x-6sQ-p9GG4MgPDYQ4VD7RqWRYASQKV_0lD29P3DWjkBJmLgtXLdXKHq38imeBFodhAW0G3sC3l3h2hRIQUGkUocNmQpuW1XwnHk3HMuwP5Q8uw5dxme5pERnbPEWKEDWGBK7JzYOR4XNM8B4_sod8tw61nEyTcajAgc-4UJM7IusbzgSZGF9ftJul8o279Y0Cewjs0dBD98V0tuXz4fgzdVJ6wdjtdYmoeq04Db_rd3Q","blinding":"uamFGF3wmhH8DFpCeO7vp6qiUjIk7YYZ2Jrt9vS0cmvAVPnwqJqLAvTsSh__1Ld9dYWSZyeJadgWuxvAkW9htQPyJG0pqUN9NtNZqOkdGmk2M2zBf3S4WCW42qrDRvFLZIw2XfuIlcVlHIHcfjKgYEWbSKHZy_fICKpb7GhSg-ed_GxA83xWCsOq0d9JkFUecZdyfUD9jr4O9BWHmIRxwz0mVI5nEqurBN9x2-w8XowB-YqoKHfn9eJxlOTgrBTfmWv-yKXYxqZLwzlg1BcavB1jVVj2rLNMe4xUSiGLDOk-3dOtSSNtAr3IVg3DSaamlrmWPM_47iQuT9Eizpao8gg"}},
{"request":{"fn":"pacing.commit.verifyOpening","commitment":"uOOhtkvNB95ODFrtAn6tjBCDRlYerkc9BH2Rur6MtlrxxDLbNKQZEtAS8bsUP6RC7RzHO6COvZGbq2GG5DiDyhliWjjhy-biZ-J-vmEy0oZ2lhT4qdSp8IEcEGn502XcW_wpbWpJYEsY7moiTTT9KWUhEW1kofIvzdMiH4FVx8JLdA87Uz5SsXg5j3v4CeZrKAgH5UN2k1hsI7MK24h87T8PIWG-DfRaa886xnURpTH7HgwZMVh-ytUAgbBAit6grPeOBg_A9cmpi4sjpDEv52nCtNzHv1Mtdcg8bLGsHJFzMFQvtcX_j2tgqJaTsfGebvv972ic6yfzfSMeIA-MTAQ","magnitude":18765801550,"blinding":"ubwYytXkMq8rEPm6YYnPAGwXClL-84Df0vKvVKAUPoaEh--cExxGDshd_oNksUCCQ0R-dk6rbs0z6A4n1_38lIKp46Qk0XjUJy-LB2DpaWIw_5y5c7wYTWly7GVFHvSgkjy7nsHR02ZobD_B08L2qiApof5ByJ93nwwPt75lp041AIXvZiaFP32CE_8LZcFe9kStehyV13ESWHnxXuIwHW3UIeQu0Ixv6DzzuU-74xK2ExPHgXQ3-qOXk2VRMAzbQblo5N_knIYvOIupIa0v63IHBHBGDRVsy01NZpze4Cyr59O5r8ZDBklMJEfCgzNLHdx03Yewg7SZZ2x8SWVuueA","recordCount":0},"answer":{"valid":false}},
{"request":{"fn":"pacing.commit.aggregate","commitments":["uZLZ4Vyl2OhKRfBom-Io","uJ-ngb1m0TpLv_d7qqEK8GXlvdK369VSWmIrz-9OWMNackBHvJWut-afmUpvOdun0dyFunuekYwmXP3mGJrHP_AcNcQkghZY0_jycjyuFXB8oqspRuYxnwhW9RI_yYUntvkxc5mbBSU52kbBvZVWr_rjJgXr4vogx8jfkWs0CxeEWNT0DVR_Y-aLGjkXKBMefbxW2rS2zmX_jljm-emBakTMGmKHACTSStiRncchFAHBjdxQH6OcniR6yAQmpHCQ51auLTRW0CuukpF7_zLVz2VgQ1g6nKZG56MFHQ3q-xTkAfRA01ybIa5w6I83mept1_DlHJJ_C0KF7jyq1NFHQFA"]},"answer":{"commitment":"uPBlGcoSdPVn1C1P0QlSq-oxyWF93Ty6UL5nmOwpYRWlrFxTJTbWM-Ngliww1tr_TZitqnV5i-aMBtxtNdu3a0yKk1kjs9HGIlTKOU5fsKsSZXW2LZHM0L3Glv5wX86P7W9wWtyCg7QujpymucUffT6nU-cw4uDEP-MOQoXlz4xt9iznlAxvRBz5heOPLNouiTtWyFdjLDaGrRkuZ9qEvXAVGWWIl8ML8f2oYgpO-QqXZjfkw8g3Ngl6XKaYG6UxtW62wfC0IG44PQhBMTq0wr9ZfxBoo0F6qX7qMrNVedZegJ0pdfQSQNbrXlaLon5R1lK6G6OMSQhJzOTKvdG9Scw"}},
{"request":{"fn":"pacing.commit.verifyOpening","commitment":"uSZhMyofjVngzEVZw7Fe3FCG8aBn4XtNvgmd3kjKBi9MR6hlxg_r0P7VkwZBxsX0VBVtL--sFIuDKUluDzcY_bifad9NqCsPh9NDhjxZMurZ-RqGpsW7oYylzdHS36UDbfXc8czkh8PBvdoxNjGcso0m5s5aQQNrPC5Dx44TX_I4elw3dWcsojPUP3IMMsJY1XSAKT0LRYioy__DWGP1PNgv501697-cOq3R47Eg9vfTgznjeag82FzO_X9MPniXmA2hPzgtdKmu073ItsgDsuDszgBnDfn4yilIOVY1A6lcjiikRpt6cF7xu4kOedbkD0JeU6ctVYydeGK_lbR0MeQ","magnitude":2804,"blinding":"uf__________kh-1RELRhGmJjMUXAbg5olIEnBEUz5joBBd9THYnNkSilBDzHGgJu98qM2eadIY2YFYU2-S-KG6fwmra2qOEi8kLauzEvP2N6JiF00xv2tYX_rlt6A1v29xw1_a1Ez9LXT5IIviWP8ySUMyj2ci2e4QA-XFCx34LMbSQbDirpzTSLH9R-kmevwbKuke5R1ssOMXmrEEKpXc9qlIO4S0s2s4YapyVeTAJ4ujYEZQwQvhlILyMXG2cd8c87lgwHQwHNk8HRdgPRR9rirvg3pilk7xXl-0qsC4wcyqS-dUq1corpEwxMfQKICrlHLUVWVTR__________w","recordCount":2},"answer":{"valid":false}},
{"request":{"fn":"pacing.commit.commit","magnitude":-3561425734298602466,"blinding":"uGHy4LD-dUvkOi-yUj2-RX-IbN8obKfyZxsgOK8jGFLJ7hETRjjFwQYfdrreEsoBUrq1EsFNzkOUPzzHKjnUv3x7OYV25pkQunn1rN3k21TYkPTVwLB7qHyZZdKfMlm9Gxqp9VQEBuBGbyjy3LuAoncbJG5JwrAas33AwFwTJ142CszWZhgSHGSbev9uIJa5WIXmzfYBsELXgz6tM6u_E0tO_bQFrrktbhEpwNOd__kjQpuwXlVZYXqmX81F1SgnN5c_t-lqRlvC9a4ga6PbgvQ-XcEQhjgt71Y3NtGtEaAaLWrPuQmW7MVN0CQKWIL8Nw4CEoD2T_UyATCXWSv_c0g"},"error":true},
{"request":{"fn":"pacing.commit.commit","magnitude":51659290050,"blinding":"uAgWv-S4jOZzOoJhTW2pE"},"answer":{"commitment":"ufYuofRDgRSsm6HOtY1kSJ908C02UwFztCn44CmjFv1Op4vn5AV5rvFEI8jnH53VQXxVZOPMBmFUhdM91RkyaaKcko8_TjnRsgUc_yMuP7b7JG-g3ZAta44Ht8d5AKvXiXMwlHxiTnAlg5F-8ox6-bd4dlfzhPq7oXLJqR06-LNO8-WbWC0LpxGICqbh0T-4Crum-qtO5F2F0whLoaP6WsVlor11KB6K4OENhUmG_c9e6TnfV4yclHKJGXQOYgTLDMfpoOv1N63XFakwXUXD31HUUtz_91TP_OttMmUAj4HTcILpmQLUSFYzoAYlCguqHMzamaKFYi4cHI1mmXZRuuQ","blinding":"uAgWv-S4jOZzOoJhTW2pE"}},
{"request":{"fn":"pacing.commit.verifyOpening","commitment":"uQgIZFOy6aBb7Xk_FGvzHhf-IEH0rCVq1wpiKgEguO971-9GGbGGizWhGre7uS3_ibCdAaRUmpmoKF5RgXQF3JRBwp7VW_1GyHQd0WzF9ayxxGDldo9_uJrGZDikHbnXpS5_zediq0YTvhU7gU_EnaCE4waRWh0-VlPpS0EphE7c6YQYBv5trNvZELnc5oEiKdrzGuooS_JpTXdN5qPBx9Pu9w75HLppxRs4PZk2uok3YQfQ3ey3EMln9URQ6VyIlPHkuHSm5gqwObFwk3L_DEulxOtgcofz8IUpOwW3eZ_K4pgpy9pzC0cTBQXl8_I6O8Osl7C86SQJQbMmchFhuBA","magnitude":46488390,"blinding":"uHKKZtdUbGBWq9xnz_Wg3Oyms8aV8vR9a4or2BGX0KYYYGJr089dPgr8mjqA4Nuhld72JH_exA98jIx4e4gFVIkDLrNAkmkWEXb4wI6kGki-kuanEt1Oh7vCDYIUnidBZxuUN8uWjhj4fUlJlyLAH7k2C_qyrYobNNnLWrhK4Cu1tp5qHPZqAeavQ1_sSkmGFUOQNVHEuprNkcf3kHyKd0GqoueAjGz4UcpE1vdcKOdEz3Nd_8Xny0uSLlmKPPEvj7DuWBUJ0o-vthOke8TK_LeBAAVzgZKEUhfERW7L_8Xs_Zl7e8QY3zoH8Bp56YJaDzq9JFYiFZOiCFoWPc8zvBA","recordCount":2048},"answer":{"valid":true}},
{"request":{"fn":"pacing.commit.aggregateBlindings","blindings":["ucpi0sGzhk8Iu76J5sC49jcyxxR0Oug6oR3Cghxbm_sNTuXN3s06Ozn6e5R2SEoJMg8jLKOtO0uOJXotrJjz6XmfsMmpCNDNU8i0ogtGomzetDJu26VJqadl-lntsGNmC0dzsUyEqjZvBepJiRTv0kS56JunHbGA_5-j59goic4VFnJRcQ_wFJxWFCgMa0tXx4Fs-E_jBEPs6goFZydIpUOsl-KH8LmpZHOO8DBB1XJf19VTtgyOe9Uui4WGfua9QhHaLjFTdC6ViZGe6BKEFR7QBuoVwwdyhdWtyiY3WPLlWhdYkBPzVVV2vEG243uCBF5oHHlGK5FJbSxt1MhxSlg","uf__________kh-1RELRhGmJjMUXAbg5olIEnBEUz5joBBd9THYnNkSilBDzHGgJu98qM2eadIY2YFYU2-S-KG6fwmra2qOEi8kLauzEvP2N6JiF00xv2tYX_rlt6A1v29xw1_a1Ez9LXT5IIviWP8ySUMyj2ci2e4QA-XFCx34LMbSQbDirpzTSLH9R-kmevwbKuke5R1ssOMXmrEEKpXc9qlIO4S0s2s4YapyVeTAJ4ujYEZQwQvhlILyMXG2cd8c87lgwHQwHNk8HRdgPRR9rirvg3pilk7xXl-0qsC4wcyqS-dUq1corpEwxMfQKICrlHLUVWVTSAAAAAAAAAAA"]},"answer":{"blinding":"ucpi0sGzhk8Iu76J5sC49jcyxxR0Oug6oR3Cghxbm_sNTuXN3s06Ozn6e5R2SEoJMg8jLKOtO0uOJXotrJjz6XmfsMmpCNDNU8i0ogtGomzetDJu26VJqadl-lntsGNmC0dzsUyEqjZvBepJiRTv0kS56JunHbGA_5-j59goic4VFnJRcQ_wFJxWFCgMa0tXx4Fs-E_jBEPs6goFZydIpUOsl-KH8LmpZHOO8DBB1XJf19VTtgyOe9Uui4WGfua9QhHaLjFTdC6ViZGe6BKEFR7QBuoVwwdyhdWtyiY3WPLlWhdYkBPzVVV2vEG243uCBF5oHHlGK5FJbSxt1MhxSlw"}},
{"request":{"fn":"pacing.commit.verifyOpening","commitment":"uqJ6jG9vb7CPs7i-jI4jUB6Ka31ASXTHCMGEG2g0emteTYnT5vpy2doA7nMJ8KPOsSnPVIQMiancxXghffmTfaiFBCLhD3q0DyjOPrMf_uveANHSNszNThJvM87FcMi-f75oMmac87emxfVdMfrDLI3Hfkwq29mblCUSfCp3GPIofkwb966hH5uKgyQDFf-YYVk4dnxV21ddF6qnNcCmt5pfa0W5VmDEj2khByafoHhf2swkN3V7xa57QlYSrnRmB_a2Hl6hA7jQGT8zM4dGe0vcicNl5d3iJAsy2Sup53kKoJJkmr2TXoly9m3HY_EQi4A7ZgHkURV6WUwVccC-O5A","magnitude":537652439135097034,"blinding":"uHfUV-otl-mZyzU_J6RgzAgzO","recordCount":0},"answer":{"valid":false}},
{"request":{"fn":"pacing.commit.commit","magnitude":-4351312334258535265,"blinding":"uSApV"},"error":true},
{"request":{"fn":"pacing.commit.aggregate","commitments":["u_P020Wjn7SNFazEssgYezGXUZP0p54sGpy7VCBdVxt6ItAnIo6FtkieQuwGM1dGHqf2i72UyKkjLvGyUGfSMdWh91RIQMoiNe8cd84xMqoN-4UuQy5eL4wgOMbA0EogiE_OIcE_sD0Ce-sKSL2WrTl8u5A2tplzEaLPjqlPGmwrRnwvpAunJ-9CTC2Q0FMLc6fj3H6bSEEC7c1LBmXPPXAnJ1ZJBQgXG__e6DTQ3zKoLTn98JDDKbVcLU01eY68WCZaefDe3nEhZheo_nrTpLrWvTIqYnRgcozBmvRsUZvYBn3eB8hmIJaotbDjHHFiMxmZIQ0KL93OaYPkZcvkgJw","u7O2N7Sv6HxCFaqsdKWywjEiGBYtZEutgJVjWwCvzl3WBJH3UvLxYo17vm4vtXskEn0glDZKnP50Wyr4yZY9i0ejoSw3OdLPEpAK7ciR6q7WNMj2eDTvo7gPML5shRgxaKZyFjcXm5i91_fN8XV7BreIBqv2T6mqUZ_3hwxcqOQrSA6z-HRDpMWx7MeIoFMQ35tFDGG8lYw0BgSD48SYWQjQjiAtnrFb4umBJHmQG9Fgye82jpPyGIV0gxqbNXkqg_yKC5sREAFTdP0AGBKmeY2qcKjNqASYPW3BC3-I509eRB3Vvvs5xRU_28sUNJflU9AQvHmr36jFOvpiAqvWobw","ufZIKYjxwzw","umXogvmPMU3seI560Uv70eNaUje2q-0KUCcLNc6wYzU7B6PsW160Yp4_1unfiRNBfCoV3RjFN84bltSBu0M5rxLmR6WH4f0pNPz9AciZDeo4fgKToW_UIoGIyD6MoDwBdhJSaq_BEwDJmVbnwCq2s8DfX0ZCQv9eSLtbUYHkTl6PURaU-MjR1K9iqe-OdXuL5Z4xMuZ79VdI42emr20lSRMkr3Vqj7E0yKQfbhuQhkwfTFhXlsC71957Oy_-2Wfdo53sEdRYXZDtjTRlSouj-wO0ZVXqbjpqCDan0SlCExj97lJ5U6a0rx_m9a7sLIqQx8W1o89ZYyZogbChWTTao7g"]},"answer":{"commitment":"u4br96awedUNcRWMZ5cQHNf64N-dKlSlnUTJ3c2pZedg5KPln5YeCqKG5Bqa0Orgq6HhZ-gnDephS0dTBNdnzaVVqVIv_fV5PkEd1uyWMb0UIw4vgan427IjnUu23gIr9FUpp3CYfYDjJWrngcBbqNSNIDPAy24MgCumiSK_h-Dw5mLcsRzWE18c3NzHbasN6huKt5PsBpXnYfXECh6-ncApBUg_O3FC8kI5RG537jCD_FAuicmK-RizwhZTqsrV08nn0y3bg9iosVBatOHg_7Qoj7LgzFoyBlxES_0lodxyBqF_t4saxohnSY9cnzcD7honE2eYX6gdkNyU5dujplQ"}},
{"request":{"fn":"pacing.commit.aggregateBlindings","blindings":["uebYKuqcaVsZgu5ru5RYJMYEBKtbAhu5TDeROZRR4x7mC8HeduGu01scTKJFQUFZSu8VcM-wQcu4VDb9qIVlwK6LtiWIKaCU6Cm-xVKg3bc2Cme1ugRyPp3EkwgXNYlp_F3qDNF2GazRuO7yXW8uTcCDifBcRLtHfG2lWfmZ81gt5JN7ez37aES34PGbWJ9K4dVJuMdGoCIjHrG83nlrypMN5Aj5yYripPDlnnXccI-F9T_oP_HODv55vsrcA5egTBfvsOi3DePJwN-A0gOqDl3JgyiZeETQjqKnqYmOjZqps_UlAP89thZUm49BO5vT_a4nUY6YmsJdOZAzUxzCnyw","uAnT_Af6AEP5S1Nto8nU","uDrrmEUOr163I7TITysimHCsyralgeKQG5TnLFlPsS5Ot_4FlRzf-0e-4KCWi9l42KUZTiGdJgxQund5zMu3fbwlt5CFfTOMCUa8QdDzGMUGBiaxFnalo8kNLS5SXhfT4NVStqHroVITrfxQU9t4vvoCRWq9BELi8JMEnbHTW0R_QzOiT57In6UZl6hmdEGo35YN2-1LnHPgopPvXQJGKWMGU_1OcRhmSWdRpf9VB2lYQxauDOJvD3O46uAi4mKcMydNfFq-meYoqRL-Ty4OJ--qBrWPPnV0F9OZP5kmym7596zCt4rznY_tSiC8hsa7SMZbNRBwN9kXQoyYRsUrtVA","uN1NoL6AogFadtZZYSn0dvCY8xNw4vTxpCKarD79DPgMAdV9ku6ht91AJwKnlThnlqeglge2vgPOV-5j53svBC_vrCpj3SPkxo6UXWU9g6EZA717ChB-SytHgAU5L38hRDFzUO_U-LDi-XDkxnYkgmC0_4pc65GFVcTlecRTVrqTDv2TpVLEzAVw5b14lbRCCk83mCV5zJSv9kUsOYDB7dUPG7R5fGGkEzDQkFrzoh5Zk7fzl20oY_KE5A4WJI7f2_jJF_kCFJHcax6Rs5WbhM-Htzz6wUIZOlH2-LYV96W2OIEjcc_pWSN95ye73Ve26XBp8Adu402ui5cfXDG8vzA"]},"answer":{"blinding":"uP8RY-4rursri1nYJ6adr73ANbBaZTsBaZ0OdhuJ0axYwX3kUncJUDt4wDSQResv_lylIZFpsVWhBkbGgOeOGiwBV3WWqVSBLDYD-ZwMvR_HK7NcBz8mUrwBQYI02xLvRYg_PGyBoHB9Ax3fVMg1T06ofhjSWsb5R0GOd_593dk1BRAhA_bdLLpwMdgoaEuXDLPEcpJSwc-HfsTxyLtpPFPlqWiy1dfAJrrvajOPoOct6SWx0q01P2xSbPyIrht_43DJVuRHn0_HnsIJju9Edf2Ptl9CmWO4TQvgSeugn4EpcPh4MITv1v-UKIuIbcY8D7oHY8VeZI5RS602SYFO3YQ"}},
{"request":{"fn":"pacing.commit.aggregateBlindings","blindings":[]},"answer":{"blinding":"uAA"}},
{"request":{"fn":"pacing.commit.verifyOpening","commitment":"uzNw4J54Kl6AqYwwX53GsgrG5LZG8fHlBUsBZRwYU_WDL9YFt0iihVqEotfbag0_RMMxH7YIqKq9TRNniRK5rlpVBsz1urOGoYu8-QwGABhD9OjGmg9shOybGSeTw-FfPEo37sWLtEYSnIW6VMCsBYF1Obj4d3HlAymGr7vQ6ckc8rNC81wcnDMrrwm5PX5NhUyMvO9WLa1wimXDbfaZPJpLNhqNM7vR5BroAAYG5tJWmZ_QYbNZGPlOLHfFFGQvHw1TqCQfzuq9N0GbXW9x9S5UUJPL0wHrrx4NB2wCvlrUkqjus-mh1V_uw1rGrwWr19Dz9w50Amglb9MKRzrtPHw","magnitude":2036542712317,"blinding":"uGmzBfUfizDYbW9BC6VGsuqNStrUb-baDMjmRr0YZGqBvVx02TCKx9Lu5EEdNVsWuy33EWiX4PmH73Hc7JqVSFWJdFlsyB9WjGgTygKhsH8_2Xuj8KiNTShoP_tX-s21Duo4zOPR40JD5o1ALQjljIzB0OOb0rt0CU_y6WDx4dWYpMla2WT_z34WtgdeaV1VVU5mayLkhAaI_YXh3-YpaNCfurgq5LI3sJ5N-hZ4Jf-PX-kG405cUlLQCsojBNk_lTS-bukR5wHQxCvrggfjZ3zzpqa-yUgHp4peWGaSIDEV2Rs9XVYSL_yBFRkM7JGtHlER4V0HYtFLF_9kzsGZTUQ","recordCount":1},"answer":{"valid":true}},
{"request":{"fn":"pacing.commit.verifyOpening","commitment":"uaX3m5M3oI0gHWkSgBjjyESo_9tdurR7NHl4_fkTbpDdneufyLBrLZrnPpD0AFNy4Xk_q0I7UuWzLxpR_fy3RV5u8KizryOuYc9rrqO2tbmD4f6kk_-1VvSC1zQosqsZJUv9lYXhpyO10i1arDgk1aZjlAhBFy5pZldTUm7onWOHhx4ohO3H8XYJrmTufEdaWfKxyOn5rQPW55VmFdLm-qIgqi5G6m0V3e5cRJbx9tGxgwAQTuO48BnARm9-lkFM3jgRAKWZ00EepqEdSbeaM_f3MguF-Z3K2rcyvWs7bPyfgSl9O91UExic0lHL1e9mrA6Mq1wVK-s04oAVRVxEd4Q","magnitude":4504032452485661,"blinding":"uYC_hExGseT_oeP61VHr-Usd9mOKGiqEEf1Do7QmomX96z2gy4XU_Y8qlkwgAupp4_06lhREfkrz52awntWaqM1TAYYGvoBKEODqG_uzGJpUyvUbyNCg1VyPvWDXFKkzBWCVPZcwzY4Mmt02UKslh8K3GODyC6w3au9daeiXnk7c-rbPiyeKNIBaKVh8IQNR8aDgHdsleyYZpdtpc7m-Ao_C4CsVRRkFDAsGMNy7MOenrvI15l4RUTHY326TCV_uOz4BDxBWBNrhXkga3Tbkl29CMoDosuSQVsRxbFcXZ4CKeRYUWNwOsLgqNkIgZG3cz-6K66VZY-w-ZaLo98I-YUw","recordCount":2},"answer":{"valid":true}}
]"#;

/// Numbers written as Python's `encode` writes them.
const P: &str = "u___________JD9qiIWjCNMTGYouA3BzRKQJOCIpnzHQCC76mOxObIlFKCHmONATd75UZs806QxswKwpt8l8UN0_hNW1tUcJF5IW1dmJefsb0TELppjftawv_XLb0Brft7jhr-1qJn6WunyQRfEsf5kkoZlHs5Fs9wgB8uKFjvwWY2kg2HFXTmmkWP6j9JM9fg2VdI9yjrZYcYvNWIIVSu57VKQdwlpZtZww1Tkq8mATxdGwIyhghfDKQXkYuNs474553LBgOhgObJ4Oi7Aeij7XFXfBvTFLJ3ivL9pVYFxg5lUl86pVq5RXSJhiY-gUQFXKOWoqsqmj__________w";
const P_PLUS_1: &str = "u___________JD9qiIWjCNMTGYouA3BzRKQJOCIpnzHQCC76mOxObIlFKCHmONATd75UZs806QxswKwpt8l8UN0_hNW1tUcJF5IW1dmJefsb0TELppjftawv_XLb0Brft7jhr-1qJn6WunyQRfEsf5kkoZlHs5Fs9wgB8uKFjvwWY2kg2HFXTmmkWP6j9JM9fg2VdI9yjrZYcYvNWIIVSu57VKQdwlpZtZww1Tkq8mATxdGwIyhghfDKQXkYuNs474553LBgOhgObJ4Oi7Aeij7XFXfBvTFLJ3ivL9pVYFxg5lUl86pVq5RXSJhiY-gUQFXKOWoqsqmkAAAAAAAAAAA";
const P_MINUS_1: &str = "u___________JD9qiIWjCNMTGYouA3BzRKQJOCIpnzHQCC76mOxObIlFKCHmONATd75UZs806QxswKwpt8l8UN0_hNW1tUcJF5IW1dmJefsb0TELppjftawv_XLb0Brft7jhr-1qJn6WunyQRfEsf5kkoZlHs5Fs9wgB8uKFjvwWY2kg2HFXTmmkWP6j9JM9fg2VdI9yjrZYcYvNWIIVSu57VKQdwlpZtZww1Tkq8mATxdGwIyhghfDKQXkYuNs474553LBgOhgObJ4Oi7Aeij7XFXfBvTFLJ3ivL9pVYFxg5lUl86pVq5RXSJhiY-gUQFXKOWoqsqmj__________g";
const Q: &str = "uf__________kh-1RELRhGmJjMUXAbg5olIEnBEUz5joBBd9THYnNkSilBDzHGgJu98qM2eadIY2YFYU2-S-KG6fwmra2qOEi8kLauzEvP2N6JiF00xv2tYX_rlt6A1v29xw1_a1Ez9LXT5IIviWP8ySUMyj2ci2e4QA-XFCx34LMbSQbDirpzTSLH9R-kmevwbKuke5R1ssOMXmrEEKpXc9qlIO4S0s2s4YapyVeTAJ4ujYEZQwQvhlILyMXG2cd8c87lgwHQwHNk8HRdgPRR9rirvg3pilk7xXl-0qsC4wcyqS-dUq1corpEwxMfQKICrlHLUVWVTR__________w";
const Q_PLUS_1: &str = "uf__________kh-1RELRhGmJjMUXAbg5olIEnBEUz5joBBd9THYnNkSilBDzHGgJu98qM2eadIY2YFYU2-S-KG6fwmra2qOEi8kLauzEvP2N6JiF00xv2tYX_rlt6A1v29xw1_a1Ez9LXT5IIviWP8ySUMyj2ci2e4QA-XFCx34LMbSQbDirpzTSLH9R-kmevwbKuke5R1ssOMXmrEEKpXc9qlIO4S0s2s4YapyVeTAJ4ujYEZQwQvhlILyMXG2cd8c87lgwHQwHNk8HRdgPRR9rirvg3pilk7xXl-0qsC4wcyqS-dUq1corpEwxMfQKICrlHLUVWVTSAAAAAAAAAAA";
const Q_MINUS_1: &str = "uf__________kh-1RELRhGmJjMUXAbg5olIEnBEUz5joBBd9THYnNkSilBDzHGgJu98qM2eadIY2YFYU2-S-KG6fwmra2qOEi8kLauzEvP2N6JiF00xv2tYX_rlt6A1v29xw1_a1Ez9LXT5IIviWP8ySUMyj2ci2e4QA-XFCx34LMbSQbDirpzTSLH9R-kmevwbKuke5R1ssOMXmrEEKpXc9qlIO4S0s2s4YapyVeTAJ4ujYEZQwQvhlILyMXG2cd8c87lgwHQwHNk8HRdgPRR9rirvg3pilk7xXl-0qsC4wcyqS-dUq1corpEwxMfQKICrlHLUVWVTR__________g";
const TOP: &str = "u_____________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________w";
/// Python: `encode(aggregate_blindings([2**2048 - 1]))`.
const TOP_MOD_Q: &str = "uNvAlXd6XPcs7OZ10fyPjLtb9sfd1mDOL_fRBWcTsZN2utfeGccv7IhBq5kwyxbzkz9T1kg2g68iwHsqSkq49uht6SomdoYE5C7O9FlnIEpT0AKNJC_lIEhHHlASldmBaUWDb7oO04Bm215muExukwj3_g0denED6ZyW3yeOqLGWW6cBXAtswoHyaotwjXFJp450Mqd96rURhKtb4j2lpkpjzyrG1Q2f7DouT9zXn3oPNb6G50ckxxBxhiNPn8Xn8ZNh8XRP4XXBKOqIPkLOtNiHUNAlqp-jnxmq2gxVqlRrqLdnnZwX67-qNcaV1U1WXAAAAAAAAAAE";

const MAX: u64 = 1 << 53;

fn call(request: Value) -> Result<Value, String> {
    rules_json(&request).map_err(|e| e.to_string())
}

fn commit(magnitude: u64, blinding: Option<&str>) -> (String, String) {
    let answer = call(json!({
        "fn": "pacing.commit.commit", "magnitude": magnitude, "blinding": blinding,
    }))
    .unwrap();
    (
        answer["commitment"].as_str().unwrap().to_string(),
        answer["blinding"].as_str().unwrap().to_string(),
    )
}

fn opens(commitment: &str, magnitude: u64, blinding: &str, record_count: Option<u64>) -> bool {
    let mut request = json!({
        "fn": "pacing.commit.verifyOpening",
        "commitment": commitment, "magnitude": magnitude, "blinding": blinding,
    });
    if let Some(count) = record_count {
        request["recordCount"] = json!(count);
    }
    let answer = call(request).unwrap();
    answer["valid"].as_bool().unwrap()
}

fn aggregate(commitments: &[&str]) -> String {
    let answer =
        call(json!({"fn": "pacing.commit.aggregate", "commitments": commitments})).unwrap();
    answer["commitment"].as_str().unwrap().to_string()
}

fn aggregate_blindings(blindings: &[&str]) -> Result<String, String> {
    let answer = call(json!({"fn": "pacing.commit.aggregateBlindings", "blindings": blindings}))?;
    Ok(answer["blinding"].as_str().unwrap().to_string())
}

fn run_cases(text: &str) -> usize {
    let cases: Vec<Value> = serde_json::from_str(text).unwrap();
    for (i, case) in cases.iter().enumerate() {
        let got = call(case["request"].clone());
        if case.get("error").is_some() {
            assert!(got.is_err(), "case {i}: Python refuses, Rust said {got:?}");
        } else {
            assert_eq!(
                got.as_ref().ok(),
                Some(&case["answer"]),
                "case {i}: {got:?}"
            );
        }
    }
    cases.len()
}

#[test]
fn every_python_case_gives_the_same_answer() {
    assert_eq!(run_cases(PYTHON_CASES), 17);
}

#[test]
#[ignore = "needs a file of cases from Python; see the top of this file"]
fn many_random_python_cases() {
    let path = std::env::var("VOUCH_COMMIT_CASES").expect("VOUCH_COMMIT_CASES");
    let text = std::fs::read_to_string(path).unwrap();
    let checked = run_cases(&text);
    eprintln!("checked {checked} cases from Python");
    assert!(checked > 0);
}

#[test]
fn a_fresh_blinding_opens_its_own_commitment() {
    let (first, r1) = commit(40, None);
    let (second, r2) = commit(40, None);
    assert_ne!(first, second, "a fresh blinding each time");
    assert_ne!(r1, r2);
    assert!(opens(&first, 40, &r1, None));
    assert!(opens(&second, 40, &r2, Some(1)));
    assert!(!opens(&first, 40, &r2, None), "the other blinding");
    assert!(!opens(&first, 41, &r1, None));
    assert!(!opens(&first, 39, &r1, None));
    // Null asks for a fresh blinding too.
    let answer =
        call(json!({"fn": "pacing.commit.commit", "magnitude": 0, "blinding": null})).unwrap();
    let (c, r) = (
        answer["commitment"].as_str().unwrap(),
        answer["blinding"].as_str().unwrap(),
    );
    assert!(opens(c, 0, r, None));
}

#[test]
fn the_same_blinding_seals_the_same_way() {
    assert_eq!(commit(5, Some("uBw")), commit(5, Some("uBw")));
    assert_eq!(commit(5, Some("uBw")).1, "uBw");
    assert_ne!(commit(5, Some("uBw")).0, commit(6, Some("uBw")).0);
}

#[test]
fn the_product_opens_to_the_sum() {
    let (a, ra) = commit(MAX - 1, None);
    let (b, rb) = commit(1, None);
    let (c, rc) = commit(12_345, None);
    let total = aggregate(&[&a, &b, &c]);
    let blinding = aggregate_blindings(&[&ra, &rb, &rc]).unwrap();
    let sum = MAX + 12_345;
    assert!(opens(&total, sum, &blinding, Some(3)));
    // Two records can hold that much. One cannot, so the same opening fails.
    assert!(opens(&total, sum, &blinding, Some(2)));
    assert!(!opens(&total, sum, &blinding, Some(1)));
    assert!(!opens(&total, sum, &blinding, None));
    assert!(!opens(&total, sum, &blinding, Some(0)));
    // Order does not matter.
    assert_eq!(aggregate(&[&c, &a, &b]), total);
    // Two of three do not open to the sum of three.
    let two = aggregate(&[&a, &b]);
    assert!(!opens(&two, sum, &blinding, Some(3)));
    let two_blinding = aggregate_blindings(&[&ra, &rb]).unwrap();
    assert!(opens(&two, MAX, &two_blinding, Some(2)));
    assert!(
        !opens(&two, MAX, &two_blinding, Some(1)),
        "2^53 is over the cap of one record"
    );
}

#[test]
fn a_changed_commitment_does_not_open() {
    let (c, r) = commit(7, Some("uAQIDBAUGBwgJ"));
    assert!(opens(&c, 7, &r, None));
    let mut letters: Vec<char> = c.chars().collect();
    for at in [1, 2, letters.len() / 2, letters.len() - 2] {
        let was = letters[at];
        letters[at] = if was == 'A' { 'B' } else { 'A' };
        let changed: String = letters.iter().collect();
        assert!(!opens(&changed, 7, &r, None), "changed at {at}");
        letters[at] = was;
    }
    // Another commitment altogether.
    assert!(!opens(&commit(7, None).0, 7, &r, None));
}

#[test]
fn a_magnitude_out_of_range_is_refused() {
    for magnitude in [
        json!(MAX),
        json!(MAX + 1),
        json!(u64::MAX),
        json!(-1),
        json!(i64::MIN),
        json!(1.5),
        json!(5.0),
        json!(1e3),
        json!("5"),
        json!(true),
        json!(null),
        json!([5]),
        json!({}),
    ] {
        let got =
            call(json!({"fn": "pacing.commit.commit", "magnitude": magnitude, "blinding": "uBw"}));
        assert!(got.is_err(), "{magnitude} was taken: {got:?}");
    }
    let missing = call(json!({"fn": "pacing.commit.commit", "blinding": "uBw"}));
    assert!(missing.is_err());
    // The largest one record may seal is taken.
    assert!(
        call(json!({"fn": "pacing.commit.commit", "magnitude": MAX - 1, "blinding": "uBw"}))
            .is_ok()
    );
}

#[test]
fn a_blinding_out_of_range_is_refused() {
    let bad = [
        json!("uAA"),
        json!(Q),
        json!(Q_PLUS_1),
        json!(P),
        json!(P_PLUS_1),
        json!(TOP),
        json!("u"),
        json!("uAAc"),
        json!("uBw=="),
        json!("uBx"),
        json!("Bw"),
        json!("zBw"),
        json!(7),
        json!(true),
        json!([]),
        json!(""),
    ];
    for blinding in bad {
        let got = call(json!({"fn": "pacing.commit.commit", "magnitude": 1, "blinding": blinding}));
        assert!(got.is_err(), "{blinding} was taken: {got:?}");
        let opened = call(
            json!({"fn": "pacing.commit.verifyOpening", "commitment": "uBA",
                                 "magnitude": 1, "blinding": blinding}),
        );
        assert_eq!(opened, Ok(json!({"valid": false})), "{blinding}");
    }
    // The largest blinding is taken and opens.
    let (c, r) = commit(3, Some(Q_MINUS_1));
    assert_eq!(r, Q_MINUS_1);
    assert!(opens(&c, 3, Q_MINUS_1, None));
}

#[test]
fn a_commitment_out_of_range_is_refused() {
    for commitment in [
        json!("uAA"),
        json!(P),
        json!(P_PLUS_1),
        json!(TOP),
        json!("uAAQ"),
        json!("uBA=="),
        json!(4),
        json!(null),
        json!("u"),
        json!(""),
    ] {
        let got = call(json!({"fn": "pacing.commit.aggregate", "commitments": [commitment]}));
        assert!(got.is_err(), "{commitment} was taken: {got:?}");
        let opened = call(
            json!({"fn": "pacing.commit.verifyOpening", "commitment": commitment,
                                 "magnitude": 1, "blinding": "uAQ"}),
        );
        assert_eq!(opened, Ok(json!({"valid": false})), "{commitment}");
    }
    for commitments in [json!(null), json!("uBA"), json!({"a": "uBA"})] {
        assert!(
            call(json!({"fn": "pacing.commit.aggregate", "commitments": commitments})).is_err()
        );
    }
    // No commitments multiply to 1, as in Python. p - 1 is taken.
    assert_eq!(aggregate(&[]), "uAQ");
    assert_eq!(aggregate(&[P_MINUS_1]), P_MINUS_1);
    assert_eq!(aggregate(&[P_MINUS_1, P_MINUS_1]), "uAQ", "(p - 1)^2 = 1");
}

#[test]
fn verify_opening_says_false_for_values_it_cannot_read() {
    let (c, r) = commit(9, Some("uBw"));
    let base = json!({"fn": "pacing.commit.verifyOpening", "commitment": c, "magnitude": 9, "blinding": r});
    assert_eq!(call(base.clone()), Ok(json!({"valid": true})));
    let changes = [
        ("recordCount", json!(0)),
        ("recordCount", json!(-1)),
        ("recordCount", json!(true)),
        ("recordCount", json!(1.0)),
        ("recordCount", json!(null)),
        ("recordCount", json!("1")),
        ("recordCount", json!(1e20)),
        ("magnitude", json!(-9)),
        ("magnitude", json!("9")),
        ("magnitude", json!(9.0)),
        ("magnitude", json!(null)),
        ("magnitude", json!(true)),
        ("blinding", json!(7)),
        ("blinding", json!(null)),
        ("commitment", json!(null)),
        ("commitment", json!(1)),
        ("commitment", json!([c])),
    ];
    for (name, value) in changes {
        let mut request = base.clone();
        request[name] = value.clone();
        assert_eq!(
            call(request),
            Ok(json!({"valid": false})),
            "{name} = {value}"
        );
    }
    // A large record count still opens a small number.
    let mut request = base.clone();
    request["recordCount"] = json!(u64::MAX);
    assert_eq!(call(request), Ok(json!({"valid": true})));
}

#[test]
fn a_request_must_be_whole_and_hold_only_known_members() {
    for name in ["commitment", "magnitude", "blinding"] {
        let mut request = json!({"fn": "pacing.commit.verifyOpening", "commitment": "uBA",
                                 "magnitude": 1, "blinding": "uAQ"});
        request.as_object_mut().unwrap().remove(name);
        assert!(call(request).is_err(), "{name} left out");
    }
    let extra = [
        json!({"fn": "pacing.commit.verifyOpening", "commitment": "uBA", "magnitude": 1, "blinding": "uAQ", "record_count": 1}),
        json!({"fn": "pacing.commit.commit", "magnitude": 1, "blinding": "uAQ", "blind": "uAQ"}),
        json!({"fn": "pacing.commit.aggregate", "commitments": [], "extra": 1}),
        json!({"fn": "pacing.commit.aggregateBlindings", "blindings": [], "commitments": []}),
    ];
    for request in extra {
        assert!(call(request.clone()).is_err(), "{request}");
    }
    for name in [
        "pacing.commit.open",
        "pacing.commit.Commit",
        "pacing.commit.",
        "pacing.commit.verify_opening",
        "pacing.commit.randomBlinding",
    ] {
        assert!(call(json!({"fn": name})).is_err(), "{name}");
    }
    assert!(call(json!([])).is_err());
}

#[test]
fn blindings_add_up_and_wrap_at_q() {
    assert_eq!(aggregate_blindings(&[]).unwrap(), "uAA");
    assert_eq!(aggregate_blindings(&[Q_MINUS_1, "uAg"]).unwrap(), "uAQ");
    assert_eq!(aggregate_blindings(&[Q]).unwrap(), "uAA");
    assert_eq!(aggregate_blindings(&[TOP]).unwrap(), TOP_MOD_Q);
    assert_eq!(aggregate_blindings(&["uAQ", "uAQ", "uAQ"]).unwrap(), "uAw");
    for bad in ["u", "uAAE", "uAQ==", "AQ", ""] {
        assert!(aggregate_blindings(&[bad]).is_err(), "{bad}");
    }
    let too_long = format!("{TOP}A");
    assert!(aggregate_blindings(&[&too_long]).is_err());
    assert!(call(json!({"fn": "pacing.commit.aggregateBlindings", "blindings": [1]})).is_err());
}

#[test]
fn the_wiping_entry_gives_the_same_answers() {
    let request = json!({"fn": "pacing.commit.commit", "magnitude": 5, "blinding": "uBw"});
    let wiped = rules_json_text(request.to_string()).unwrap();
    assert_eq!(wiped, call(request).unwrap());
    // A name twice is refused there.
    let twice = r#"{"fn":"pacing.commit.commit","magnitude":5,"blinding":"uBw","blinding":"uCA"}"#;
    assert!(rules_json_text(twice.to_string()).is_err());
}

// ---------------------------------------------------------------------------
// The device list
// ---------------------------------------------------------------------------

use vouch_core::data_integrity::{sign, BuildProofOptions};
use vouch_core::keys::Ed25519KeyPair;

/// Cases from Python's `census.py`: signed enrollments and decommissions, and
/// the census or reasons Python gives.
const PYTHON_CENSUS_CASES: &str = r#"[
{"request":{"fn":"pacing.census.censusDeviceDids","enrollments":[]},"answer":{"deviceDids":[]}},
{"request":{"fn":"pacing.census.buildCensus","operator":"did:web:op0.example.com","enrollments":[],"publicKeys":{"did:web:op0.example.com":{"crv":"Ed25519","kty":"OKP","x":"XcSwcJpZDpzjb3B6AjRxBNGjTdhNoHzR_KkU992cdN0"}}},"answer":{"census":{"operator":"did:web:op0.example.com","root":"u47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU","cardinality":0,"deviceDids":[],"commitment":{"operator":"did:web:op0.example.com","root":"u47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU","cardinality":0},"commitmentDigest":"uTSiRG-IGz8fRr6bm6YFM1OHbaiNCSU0WrDGEN6hpp1M"},"reasons":[]}},
{"request":{"fn":"pacing.census.decommissionDevice","operator":"did:web:op2.example.com","deviceDid":"did:key:z6Mkdev796","period":"2026-Q2","reason":"maintenance","validFrom":"2026-12-24T15:40:50Z","id":"urn:uuid:f1c55c2b-3353-4a2e-9bd6-7584b24779eb"},"answer":{"credential":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceDecommissionCredential"],"id":"urn:uuid:f1c55c2b-3353-4a2e-9bd6-7584b24779eb","issuer":"did:web:op2.example.com","validFrom":"2026-12-24T15:40:50Z","credentialSubject":{"id":"did:key:z6Mkdev796","operator":"did:web:op2.example.com","period":"2026-Q2","reason":"maintenance"}}}},
{"request":{"fn":"pacing.census.enrollDevice","operator":"did:web:op2.example.com","deviceDid":"did:key:z6Mkdev328","deviceId":"sn-54","hardwareAttestation":{"q":8},"validFrom":"2026-12-24T15:40:51Z","id":"urn:uuid:6c8ba93a-e59e-41f8-9f6f-05a29356166f","deviceClass":"gpu"},"answer":{"credential":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:6c8ba93a-e59e-41f8-9f6f-05a29356166f","issuer":"did:web:op2.example.com","validFrom":"2026-12-24T15:40:51Z","credentialSubject":{"id":"did:key:z6Mkdev328","deviceId":"sn-54","deviceClass":"gpu","operator":"did:web:op2.example.com","hardwareAttestation":{"q":8}}}}},
{"request":{"fn":"pacing.census.buildCensus","operator":"did:web:op2.example.com","enrollments":[{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:b28d8d0c-1303-4170-bcb4-4b89f9a77453","issuer":"did:web:someone.example.com","validFrom":"2026-12-24T15:40:51Z","credentialSubject":{"id":"did:example:\u00e9439","deviceId":"serial-e:\u00e9439","deviceClass":"accelerator","operator":"did:web:op2.example.com","hardwareAttestation":{"vendor":"acme","quote":17951782362739931901}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:51Z","verificationMethod":"did:web:op2.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z2ZcMysQHnRtV1E384YFkLspFZLtnnEqx7f96MCSaRSSixULELS7WY2KA2t4CwmQXFpJFZj9Hxjj5r1ZHFj1Wz9fD"}}],"publicKeys":{"did:web:op2.example.com":null}},"answer":{"census":null,"reasons":["invalid_proof"]}},
{"request":{"fn":"pacing.census.chainCensus","prior":{"operator":"did:web:op2.example.com","root":"uAAAA","cardinality":0,"deviceDids":[],"commitment":{"operator":"did:web:op2.example.com","root":"uAAAA","cardinality":0},"commitmentDigest":"uUr5NzsoA6YB66tOcGloDRiu7Q439Knr2b-tK1Zfev7k"},"period":"2026-Q2","enrollments":[],"decommissions":[{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceDecommissionCredential"],"id":"urn:uuid:6aa9c2d4-6419-44fd-a5b1-c46696c87676","issuer":"did:web:op2.example.com","validFrom":"2026-12-24T15:40:51Z","credentialSubject":{"id":"did:web:nobody.example.com","operator":"did:web:op2.example.com","period":"2026-Q2","reason":"gone"},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:51Z","verificationMethod":"did:web:op2.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z22ZhUTqtCiKLXY9DfTRf4WZwcjBjqWHBdQ87EyMTUx3mxAtAAxeg8SshW83wdQicukm2wqYrCShj8yz8erUueVwu"}}],"priorEnrollments":[],"publicKeys":{"did:web:op2.example.com":{"crv":"Ed25519","kty":"OKP","x":"8E0lOfPv0exCvSr9FnHR0XGtzKLUgWFojAgCxIO5vsU"}}},"answer":{"census":null,"reasons":["census_mismatch","unknown_device"]}},
{"request":{"fn":"pacing.census.chainCensus","prior":{"operator":"did:web:op2.example.com","root":"uTrKLl5gPlojNx1LTtRpvsxSZqYS3LZwklMr4_lfHBGM","cardinality":1,"deviceDids":["did:web:dev900.example.com"],"commitment":{"operator":"did:web:op2.example.com","root":"uTrKLl5gPlojNx1LTtRpvsxSZqYS3LZwklMr4_lfHBGM","cardinality":1},"commitmentDigest":"u8LBwv-sEJy48HVZwn8QThi5RDqYhD-eQzgPbuODiw5U"},"period":"2026-Q2","enrollments":[{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:2160af9c-578e-4ce1-881c-1a4d58e3da77","issuer":"did:web:op2.example.com","validFrom":"2026-12-24T15:40:51Z","credentialSubject":{"id":"did:example:\u00e9227","deviceId":"changed","deviceClass":"accelerator","operator":"did:web:op2.example.com","hardwareAttestation":{"vendor":"acme","quote":2263023660880758322}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:51Z","verificationMethod":"did:web:op2.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z3MxQJCEnEdayxZuft7CkUvTW8CfTopzebhJFvRsGV63MbKcXJ4hzd5XHAsfFx9otrHs84fqm9zpQGpc7NdpfdFrR"}}],"decommissions":[],"priorEnrollments":[],"publicKeys":{"did:web:op2.example.com":{"crv":"Ed25519","kty":"OKP","x":"8E0lOfPv0exCvSr9FnHR0XGtzKLUgWFojAgCxIO5vsU"}}},"answer":{"census":null,"reasons":["census_mismatch","invalid_proof"]}},
{"request":{"fn":"pacing.census.censusDeviceDids","enrollments":[{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:54bb67ab-c9ac-4ccd-a638-a6a702300960","issuer":"did:web:op1.example.com","validFrom":"2026-12-24T15:40:51Z","credentialSubject":{"id":"did:key:z6Mkdev688","deviceId":"serial-dev688","deviceClass":"accelerator","operator":"did:web:op1.example.com","hardwareAttestation":{"vendor":"acme","quote":9002770247930913113}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:51Z","verificationMethod":"did:web:op1.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z421USvnrd5RWS8v6mLoAfVWTijD8WkbXFpyXBq3V8BU4pEST6VRpn2tYSt4z1d1ThAcav7KWUPpcPgvaCRk1Uo5G"}},{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:020d2051-a1fc-4231-8171-c4b2826ce5ec","issuer":"did:web:op1.example.com","validFrom":"2026-12-24T15:40:51Z","credentialSubject":{"id":"did:web:dev550.example.com","deviceId":"serial-le.com","deviceClass":"accelerator","operator":"did:web:op1.example.com","hardwareAttestation":{"vendor":"acme","quote":11403009071499490413}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:51Z","verificationMethod":"did:web:op1.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z3HZb93gPrfpyBUTDmGERhmnvgbzD1kbnxWcwtGLs75oexhtAG4rtu2wwLWFD4Em8QUtjDpa9LJBB13ms44d7wPBb"}},[1],{"credentialSubject":3}]},"error":true},
{"request":{"fn":"pacing.census.buildCensus","operator":"did:web:op0.example.com","enrollments":[{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:932c02ad-1de4-46a2-ab38-97e7ee235599","issuer":"did:web:op0.example.com","validFrom":"2026-12-24T15:40:51Z","credentialSubject":{"id":"did:example:\u00e9308","deviceId":"serial-e:\u00e9308","deviceClass":"accelerator","operator":"did:web:op0.example.com","hardwareAttestation":{"vendor":"acme","quote":195435872988048279}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:51Z","verificationMethod":"did:web:op0.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z4hN2vbVzpcpWjhL1vT95KESmrGqicD4ynEeXCrJQ3kXuuwiw1xeyXvu7Twx9zBbNa8JsqXmW3EUs928TKxM7EHr4"}},{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:5e02ee7f-e297-447a-9d5f-9af52868bc5c","issuer":"did:web:op0.example.com","validFrom":"2026-12-24T15:40:51Z","credentialSubject":{"id":"did:web:Dev909.example.com","deviceId":"serial-le.com","deviceClass":"accelerator","operator":"did:web:op0.example.com","hardwareAttestation":{"vendor":"acme","quote":11782158138379507524}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:51Z","verificationMethod":"did:web:op0.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"zQqvpfxrQnYL2CxZJ2DT76GmQSLvqsNSyU3WeAzE5uexg8Xpgk5DRMJLYGr6zVa3EbayXwH7g2zzyFNJvegRmCgc"}}],"publicKeys":{"did:web:op0.example.com":"z6MkkmHuz15htb2LoaMAG1k4sgMnAdjEcHwHhhvSzhTx7eRS"}},"answer":{"census":{"operator":"did:web:op0.example.com","root":"urLq5dVdfWjFDpIclR3TWIEm5R2Z1-N8iyqTxpo2-LoQ","cardinality":2,"deviceDids":["did:example:\u00e9308","did:web:Dev909.example.com"],"commitment":{"operator":"did:web:op0.example.com","root":"urLq5dVdfWjFDpIclR3TWIEm5R2Z1-N8iyqTxpo2-LoQ","cardinality":2},"commitmentDigest":"uwC2b6lty-7Xoa46plqYqzbfJKZd013ARfUIX7Rf75Yw"},"reasons":[]}},
{"request":{"fn":"pacing.census.chainCensus","prior":{"operator":"did:web:op0.example.com","root":"uwDxUeyiajto7O7CfSN03uuJLhT458e4Ntq_LPI7ZrVA","cardinality":1,"deviceDids":["did:web:Dev127.example.com"],"commitment":{"operator":"did:web:op0.example.com","root":"uwDxUeyiajto7O7CfSN03uuJLhT458e4Ntq_LPI7ZrVA","cardinality":1},"commitmentDigest":"uo2aPZWwEKVtTKpcmIQUmzqzO-O4HHCLjH-b_jzzoXTM"},"period":"2026-Q2","enrollments":[{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:e2aeb427-cd0f-4709-be3c-cf33b4c2c09a","issuer":"did:web:op0.example.com","validFrom":"2026-12-24T15:40:51Z","credentialSubject":{"id":"did:key:z6Mkdev372","deviceId":"serial-dev372","deviceClass":"accelerator","operator":"did:web:op0.example.com","hardwareAttestation":{"vendor":"acme","quote":5351936782879417107}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:51Z","verificationMethod":"did:web:op0.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z5y1M3LevoJ7RTjVhRkyDWXnEjLTa6xzDgenkahFfzCh6TaKHdLRimN9pq75KDZJJz6LteQcFguwj8qvfjx1SQ4xw"}},{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:266e5d16-7321-423f-987e-74f3bc5aca36","issuer":"did:web:op0.example.com","validFrom":"2026-12-24T15:40:51Z","credentialSubject":{"id":"did:key:z6Mkdev751","deviceId":"serial-dev751","deviceClass":"accelerator","operator":"did:web:op0.example.com","hardwareAttestation":{"vendor":"acme","quote":8874799681910636877}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:51Z","verificationMethod":"did:web:op0.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z2S6at96bRvZ8XM7nRRARQPDXJssVTPLFnC27zWPXYhbKTZqZRhjtrV6A7RDi7qWKjVa3ctzS5jjwtT4RpATrdGAx"}},{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:ab0034b5-83d2-4d9a-b530-6465e43f3935","issuer":"did:web:op0.example.com","validFrom":"2026-12-24T15:40:51Z","credentialSubject":{"id":"did:web:Dev116.example.com","deviceId":"serial-le.com","deviceClass":"accelerator","operator":"did:web:op0.example.com","hardwareAttestation":{"vendor":"acme","quote":9358992483067393638}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:51Z","verificationMethod":"did:web:op0.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z2StJ8vNFzFn8f7vmmnhWWWXWbNrWzqWnz3rDoiMJNR7Dev6in5JPjnTbdThkku7w8cpVwBDL3ntrp59vUXvtzCdN"}}],"decommissions":[],"priorEnrollments":[{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:1e932cdb-822d-44f0-8551-246f8b939ec0","issuer":"did:web:op0.example.com","validFrom":"2026-12-24T15:40:51Z","credentialSubject":{"id":"did:web:Dev127.example.com","deviceId":"serial-le.com","deviceClass":"accelerator","operator":"did:web:op0.example.com","hardwareAttestation":{"vendor":"acme","quote":2578453626299058913}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:51Z","verificationMethod":"did:web:op0.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z27phmacwsMTER2zpS1mLNpqK6o8PV641GmAcxSPMueKSfHPVRQvmxCvcfymZ8tgtVWeoGU1CxFcwwR8rMsxKCNBM"}}],"publicKeys":{"did:web:op0.example.com":"{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"XcSwcJpZDpzjb3B6AjRxBNGjTdhNoHzR_KkU992cdN0\"}"}},"answer":{"census":{"operator":"did:web:op0.example.com","root":"uHG-h4yTHhvoLr7PugpCdnIeqCHqTGOp2AOE-ZmJm7VM","cardinality":4,"deviceDids":["did:key:z6Mkdev372","did:key:z6Mkdev751","did:web:Dev116.example.com","did:web:Dev127.example.com"],"commitment":{"operator":"did:web:op0.example.com","root":"uHG-h4yTHhvoLr7PugpCdnIeqCHqTGOp2AOE-ZmJm7VM","cardinality":4},"commitmentDigest":"ui2WhQdXloW5FJ7RCShBERh3q_av2wrOSZmQtjcoqRb4"},"reasons":[]}},
{"request":{"fn":"pacing.census.chainCensus","prior":{"operator":"did:web:op1.example.com","root":"uefaBMpzJamLWIeOk9DZxu22WA68cX1qzncbZPrwqaPA","cardinality":4,"deviceDids":["did:key:z6Mkdev875","did:key:z6Mkdev812","did:key:z6Mkdev310","did:example:\u00e9524"],"commitment":{"operator":"did:web:op1.example.com","root":"uefaBMpzJamLWIeOk9DZxu22WA68cX1qzncbZPrwqaPA","cardinality":4},"commitmentDigest":"upLzQxuAgOFEimyzJzXKn-kZN_HerOdhnf-MxZPCunTU"},"period":null,"enrollments":[{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:127fdfad-08cf-4afe-8b94-7eb1222dff54","issuer":"did:web:op1.example.com","validFrom":"2026-12-24T15:40:50Z","credentialSubject":{"id":"did:key:z6Mkdev875","deviceId":"serial-dev875","deviceClass":"accelerator","operator":"did:web:op1.example.com","hardwareAttestation":{"vendor":"acme","quote":657677712248192467}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:50Z","verificationMethod":"did:web:op1.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z25WzehEGUged7QcvY3HdaS2k9D9D9UdtSW1qjqtmkJsRSBhkGg6mLW5y4G32J3DiJknJd51tsHDtTFyDC4C3gzRv"}}],"decommissions":[],"priorEnrollments":[{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:404449a9-7b33-43a8-8062-369b2d78627d","issuer":"did:web:op1.example.com","validFrom":"2026-12-24T15:40:48Z","credentialSubject":{"id":"did:key:z6Mkdev875","deviceId":"serial-dev875","deviceClass":"accelerator","operator":"did:web:op1.example.com","hardwareAttestation":{"vendor":"acme","quote":14829343298631886456}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:48Z","verificationMethod":"did:web:op1.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z34VgPENatUKNxEHKHSQyKQcHL9ms44uK91UWSxCoRHeRBFvNHHYXmrDahPNGyWrh9KTuSrafbtGvU22QamY33C64"}},{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:4d4aba40-a5e2-4829-9a08-49d377535081","issuer":"did:web:op1.example.com","validFrom":"2026-12-24T15:40:48Z","credentialSubject":{"id":"did:example:\u00e9524","deviceId":"serial-e:\u00e9524","deviceClass":"accelerator","operator":"did:web:op1.example.com","hardwareAttestation":{"vendor":"acme","quote":11325541433240190585}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:48Z","verificationMethod":"did:web:op1.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z5CP7yZxNp4jn5t8zFYDgPUBPyQMwLteGZZUR353yCcPpZ1PV2ein8tLb97qLvQCKowse9YwgFF1e6A4frskHb1Sn"}},{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:f35923ce-9061-4c22-b9d3-c4f70ba3c917","issuer":"did:web:op1.example.com","validFrom":"2026-12-24T15:40:48Z","credentialSubject":{"id":"did:key:z6Mkdev812","deviceId":"serial-dev812","deviceClass":"accelerator","operator":"did:web:op1.example.com","hardwareAttestation":{"vendor":"acme","quote":8238189578454333843}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:48Z","verificationMethod":"did:web:op1.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z57yjWjStQGTs76ZTRcCbYR8oBaFLGfe5yuQt65ajYukGTygN4c8VJdGyHB88BNeYcBPhu3gNgWx6S59gks2PfcYe"}},{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:d1ad09e9-5d3b-471a-9f75-e52d9b709954","issuer":"did:web:op1.example.com","validFrom":"2026-12-24T15:40:48Z","credentialSubject":{"id":"did:key:z6Mkdev310","deviceId":"serial-dev310","deviceClass":"accelerator","operator":"did:web:op1.example.com","hardwareAttestation":{"vendor":"acme","quote":9937141309157814053}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:48Z","verificationMethod":"did:web:op1.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z4Y2uXGXLpFznHystdyrAMBKvD1hVa9urQHzpe5BBEDopBTDUA7To1QkdzhzfwyipFbE7dZFP3MQzG44oL5u2veBr"}},{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":["VerifiableCredential","VouchDeviceEnrollmentCredential"],"id":"urn:uuid:404449a9-7b33-43a8-8062-369b2d78627d","issuer":"did:web:op1.example.com","validFrom":"2026-12-24T15:40:48Z","credentialSubject":{"id":"did:key:z6Mkdev875","deviceId":"serial-dev875","deviceClass":"accelerator","operator":"did:web:op1.example.com","hardwareAttestation":{"vendor":"acme","quote":14829343298631886456}},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1","https://vouch-protocol.com/pacing/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T15:40:48Z","verificationMethod":"did:web:op1.example.com#key-1","proofPurpose":"assertionMethod","proofValue":"z34VgPENatUKNxEHKHSQyKQcHL9ms44uK91UWSxCoRHeRBFvNHHYXmrDahPNGyWrh9KTuSrafbtGvU22QamY33C64"}}],"publicKeys":{"did:web:op1.example.com":"z6MknhvWccTPkwKHuWEbpSfvmaGzZCZTJ8jXAizbm9NeFjhn"}},"error":true}
]"#;

/// The root of a census with no devices: SHA-256 of nothing.
const EMPTY_ROOT: &str = "u47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU";

const PERIOD: &str = "2026-Q4";

struct Operator {
    seed: [u8; 32],
    did: String,
    key: String,
}

fn operator(n: u8) -> Operator {
    let seed = [n; 32];
    Operator {
        seed,
        did: format!("did:web:op{n}.example.com"),
        key: Ed25519KeyPair::from_seed(&seed).public_multikey(),
    }
}

fn signed(by: &Operator, unsigned: &Value) -> Value {
    let options = BuildProofOptions::new(format!("{}#key-1", by.did), "2026-12-01T00:00:00Z");
    sign(unsigned, &by.seed, &options).unwrap()
}

fn unsigned_enrollment(op: &str, device: &str) -> Value {
    call(json!({
        "fn": "pacing.census.enrollDevice", "operator": op, "deviceDid": device,
        "deviceId": format!("sn-{device}"), "hardwareAttestation": {"vendor": "acme"},
        "validFrom": "2026-12-01T00:00:00Z",
    }))
    .unwrap()["credential"]
        .clone()
}

fn enroll(by: &Operator, device: &str) -> Value {
    signed(by, &unsigned_enrollment(&by.did, device))
}

fn decommission(by: &Operator, device: &str, period: &str, bound: Option<&str>) -> Value {
    let unsigned = call(json!({
        "fn": "pacing.census.decommissionDevice", "operator": by.did, "deviceDid": device,
        "period": period, "reason": "retired", "censusCommitment": bound,
        "validFrom": "2026-12-02T00:00:00Z",
    }))
    .unwrap()["credential"]
        .clone();
    signed(by, &unsigned)
}

fn keys(by: &Operator) -> Value {
    json!({ by.did.as_str(): by.key })
}

fn build(by: &Operator, enrollments: &[Value]) -> Value {
    call(json!({
        "fn": "pacing.census.buildCensus", "operator": by.did,
        "enrollments": enrollments, "publicKeys": keys(by),
    }))
    .unwrap()
}

fn reasons(answer: &Value) -> Vec<String> {
    let mut out: Vec<String> = answer["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap().to_string())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn chain(
    prior: &Value,
    prior_enrollments: &[Value],
    decommissions: &[Value],
    enrollments: &[Value],
    by: &Operator,
) -> Value {
    call(json!({
        "fn": "pacing.census.chainCensus", "prior": prior, "period": PERIOD,
        "enrollments": enrollments, "decommissions": decommissions,
        "priorEnrollments": prior_enrollments, "publicKeys": keys(by),
    }))
    .unwrap()
}

#[test]
fn every_python_census_case_gives_the_same_answer() {
    assert_eq!(run_cases(PYTHON_CENSUS_CASES), 11);
}

#[test]
#[ignore = "needs a file of cases from Python; see the top of this file"]
fn many_random_python_census_cases() {
    let path = std::env::var("VOUCH_CENSUS_CASES").expect("VOUCH_CENSUS_CASES");
    let text = std::fs::read_to_string(path).unwrap();
    let checked = run_cases(&text);
    eprintln!("checked {checked} census cases from Python");
    assert!(checked > 0);
}

#[test]
fn a_census_is_sorted_and_the_same_in_any_order() {
    let op = operator(1);
    let devices = [
        "did:web:c.example.com",
        "did:web:a.example.com",
        "did:web:b.example.com",
    ];
    let enrollments: Vec<Value> = devices.iter().map(|d| enroll(&op, d)).collect();
    let first = build(&op, &enrollments);
    assert_eq!(reasons(&first), Vec::<String>::new());
    let census = &first["census"];
    assert_eq!(census["cardinality"], json!(3));
    assert_eq!(
        census["deviceDids"],
        json!([
            "did:web:a.example.com",
            "did:web:b.example.com",
            "did:web:c.example.com"
        ])
    );
    let mut reversed = enrollments.clone();
    reversed.reverse();
    assert_eq!(build(&op, &reversed), first);
    // The commitment and its digest are what the census says.
    assert_eq!(
        census["commitment"],
        json!({"operator": op.did, "root": census["root"], "cardinality": 3})
    );
    // A proof that carries the document's own @context leaves the root as it is.
    let mut with_context = enrollments[0].clone();
    with_context["proof"]["@context"] = with_context["@context"].clone();
    let other = build(
        &op,
        &[with_context, enrollments[1].clone(), enrollments[2].clone()],
    );
    assert_eq!(other["census"]["root"], census["root"]);
    // No devices: the root of nothing.
    let empty = build(&op, &[]);
    assert_eq!(empty["census"]["root"], json!(EMPTY_ROOT));
    assert_eq!(empty["census"]["cardinality"], json!(0));
}

#[test]
fn a_bad_enrollment_gives_its_reason_and_no_census() {
    let op = operator(2);
    let stranger = operator(3);
    let good = enroll(&op, "did:web:a.example.com");

    let mut changed = good.clone();
    changed["credentialSubject"]["deviceId"] = json!("another");
    let mut new_context = good.clone();
    new_context["proof"]["@context"] = json!(["https://example.com/other"]);
    let mut wrong_type = good.clone();
    wrong_type["type"] = json!(["VerifiableCredential", "VouchDeviceDecommissionCredential"]);
    let mut no_proof = good.clone();
    no_proof.as_object_mut().unwrap().remove("proof");
    let mut deep = json!(1);
    for _ in 0..130 {
        deep = json!([deep]);
    }
    let mut too_deep = unsigned_enrollment(&op.did, "did:web:deep.example.com");
    too_deep["credentialSubject"]["hardwareAttestation"]["deep"] = deep;
    let too_deep = signed(&op, &too_deep);

    let cases: Vec<(Value, &str)> = vec![
        (changed, "invalid_proof"),
        (new_context, "invalid_proof"),
        (wrong_type, "invalid_proof"),
        (no_proof, "invalid_proof"),
        (too_deep, "invalid_proof"),
        (json!("text"), "invalid_proof"),
        (json!(null), "invalid_proof"),
        (enroll(&stranger, "did:web:b.example.com"), "invalid_proof"),
        (
            decommission(&op, "did:web:a.example.com", PERIOD, None),
            "invalid_proof",
        ),
        (good.clone(), "duplicate_device"),
        (
            signed(&op, &{
                let mut u = unsigned_enrollment(&op.did, "did:web:c.example.com");
                u["credentialSubject"]["operator"] = json!(stranger.did);
                u
            }),
            "operator_mismatch",
        ),
        (
            signed(&op, &{
                let mut u = unsigned_enrollment(&op.did, "did:web:c.example.com");
                u["issuer"] = json!({"id": op.did});
                u
            }),
            "operator_mismatch",
        ),
        (
            signed(&op, &{
                let mut u = unsigned_enrollment(&op.did, "x");
                u["credentialSubject"]["id"] = json!("");
                u
            }),
            "unknown_device",
        ),
        (
            signed(&op, &{
                let mut u = unsigned_enrollment(&op.did, "x");
                u["credentialSubject"].as_object_mut().unwrap().remove("id");
                u
            }),
            "unknown_device",
        ),
    ];
    for (bad, reason) in cases {
        let answer = build(&op, &[good.clone(), bad.clone()]);
        assert_eq!(answer["census"], Value::Null, "{reason}: {bad}");
        assert_eq!(reasons(&answer), vec![reason.to_string()], "{bad}");
    }
    // The wrong key, or no key, refuses every enrollment.
    for public_keys in [
        json!({}),
        json!({ op.did.as_str(): stranger.key }),
        json!({ op.did.as_str(): null }),
        json!({ op.did.as_str(): "not a key" }),
    ] {
        let answer = call(
            json!({"fn": "pacing.census.buildCensus", "operator": op.did,
                                 "enrollments": [good.clone()], "publicKeys": public_keys}),
        )
        .unwrap();
        assert_eq!(reasons(&answer), vec!["invalid_proof".to_string()]);
        assert_eq!(answer["census"], Value::Null);
    }
    // A type that is a number is an error, as in Python.
    let mut numbered = good.clone();
    numbered["type"] = json!(5);
    assert!(call(
        json!({"fn": "pacing.census.buildCensus", "operator": op.did,
                        "enrollments": [numbered], "publicKeys": keys(&op)})
    )
    .is_err());
}

#[test]
fn the_next_census_follows_the_signed_changes() {
    let op = operator(4);
    let a = enroll(&op, "did:web:a.example.com");
    let b = enroll(&op, "did:web:b.example.com");
    let c = enroll(&op, "did:web:c.example.com");
    let prior_enrollments = vec![a.clone(), b.clone(), c.clone()];
    let prior = build(&op, &prior_enrollments)["census"].clone();
    let digest = prior["commitmentDigest"].as_str().unwrap().to_string();
    let d = enroll(&op, "did:web:d.example.com");
    let gone = decommission(&op, "did:web:b.example.com", PERIOD, Some(&digest));
    let next = chain(
        &prior,
        &prior_enrollments,
        std::slice::from_ref(&gone),
        std::slice::from_ref(&d),
        &op,
    );
    assert_eq!(reasons(&next), Vec::<String>::new());
    // The same as a census built from what is left.
    assert_eq!(next, build(&op, &[a.clone(), c.clone(), d.clone()]));
    // A decommission that names no census counts too.
    let unbound = decommission(&op, "did:web:b.example.com", PERIOD, None);
    assert_eq!(
        chain(
            &prior,
            &prior_enrollments,
            &[unbound],
            std::slice::from_ref(&d),
            &op
        ),
        next
    );
    // Nothing changed: the same census again.
    let same = chain(&prior, &prior_enrollments, &[], &[], &op);
    assert_eq!(same["census"], prior);
}

#[test]
fn a_bad_change_gives_its_reason_and_no_census() {
    let op = operator(5);
    let stranger = operator(6);
    let a = enroll(&op, "did:web:a.example.com");
    let b = enroll(&op, "did:web:b.example.com");
    let prior_enrollments = vec![a.clone(), b.clone()];
    let prior = build(&op, &prior_enrollments)["census"].clone();
    let digest = prior["commitmentDigest"].as_str().unwrap().to_string();

    let check = |answer: Value, want: &[&str]| {
        assert_eq!(answer["census"], Value::Null, "{answer}");
        let want: Vec<String> = want.iter().map(|s| s.to_string()).collect();
        assert_eq!(reasons(&answer), want);
    };
    // An old decommission, for another period.
    let old = decommission(&op, "did:web:a.example.com", "2026-Q3", None);
    check(
        chain(&prior, &prior_enrollments, &[old], &[], &op),
        &["wrong_period"],
    );
    // A decommission bound to another census.
    let other = decommission(&op, "did:web:a.example.com", PERIOD, Some("uAnotherCensus"));
    check(
        chain(&prior, &prior_enrollments, &[other], &[], &op),
        &["census_mismatch"],
    );
    // A device that is not there.
    let nobody = decommission(&op, "did:web:z.example.com", PERIOD, Some(&digest));
    check(
        chain(&prior, &prior_enrollments, &[nobody], &[], &op),
        &["unknown_device"],
    );
    // The same device removed twice.
    let gone = decommission(&op, "did:web:a.example.com", PERIOD, None);
    check(
        chain(&prior, &prior_enrollments, &[gone.clone(), gone], &[], &op),
        &["unknown_device"],
    );
    // A device enrolled again while it is there.
    check(
        chain(
            &prior,
            &prior_enrollments,
            &[],
            &[enroll(&op, "did:web:a.example.com")],
            &op,
        ),
        &["duplicate_device"],
    );
    // Signed by someone else.
    let forged = decommission(&stranger, "did:web:a.example.com", PERIOD, None);
    check(
        chain(&prior, &prior_enrollments, &[forged], &[], &op),
        &["invalid_proof"],
    );
    check(
        chain(
            &prior,
            &prior_enrollments,
            &[],
            &[enroll(&stranger, "did:web:s.example.com")],
            &op,
        ),
        &["invalid_proof"],
    );
    // The last census's enrollments do not add up to it.
    check(
        chain(&prior, std::slice::from_ref(&a), &[], &[], &op),
        &["census_mismatch"],
    );
    check(
        chain(&prior, &[a.clone(), b.clone(), b.clone()], &[], &[], &op),
        &["duplicate_device"],
    );
    let mut changed = b.clone();
    changed["credentialSubject"]["deviceId"] = json!("swapped");
    check(
        chain(&prior, &[a.clone(), changed], &[], &[], &op),
        &["census_mismatch", "invalid_proof"],
    );
    // An enrollment that is not in the last census is passed over there.
    let extra = enroll(&op, "did:web:x.example.com");
    let ok = chain(&prior, &[a.clone(), b.clone(), extra], &[], &[], &op);
    assert_eq!(ok["census"], prior);
    // A census with a changed root, size or list.
    let mut wrong = prior.clone();
    wrong["root"] = json!(EMPTY_ROOT);
    wrong.as_object_mut().unwrap().remove("commitment");
    wrong.as_object_mut().unwrap().remove("commitmentDigest");
    check(
        chain(&wrong, &prior_enrollments, &[], &[], &op),
        &["census_mismatch"],
    );
    let mut wrong = prior.clone();
    wrong["deviceDids"] = json!(["did:web:a.example.com"]);
    check(
        chain(&wrong, &prior_enrollments, &[], &[], &op),
        &["census_mismatch"],
    );
    let mut wrong = prior.clone();
    wrong["deviceDids"] = json!(["did:web:a.example.com", "did:web:a.example.com"]);
    check(
        chain(&wrong, &prior_enrollments, &[], &[], &op),
        &["census_mismatch"],
    );
    // The list is sorted before it is compared, as in Python.
    let mut turned = prior.clone();
    turned["deviceDids"] = json!(["did:web:b.example.com", "did:web:a.example.com"]);
    let ok = chain(&turned, &prior_enrollments, &[], &[], &op);
    assert_eq!(ok["census"], prior);
    // The wrong key refuses everything.
    let answer = call(json!({
        "fn": "pacing.census.chainCensus", "prior": prior, "period": PERIOD,
        "enrollments": [], "decommissions": [], "priorEnrollments": prior_enrollments,
        "publicKeys": keys(&stranger),
    }))
    .unwrap();
    assert_eq!(
        reasons(&answer),
        vec!["census_mismatch".to_string(), "invalid_proof".to_string()]
    );
}

#[test]
fn a_census_request_must_be_whole() {
    let op = operator(7);
    let a = enroll(&op, "did:web:a.example.com");
    let prior = build(&op, std::slice::from_ref(&a))["census"].clone();
    let base = json!({
        "fn": "pacing.census.chainCensus", "prior": prior, "period": PERIOD,
        "enrollments": [], "decommissions": [], "priorEnrollments": [a],
        "publicKeys": keys(&op),
    });
    assert!(call(base.clone()).is_ok());
    for (name, value) in [
        ("period", json!("")),
        ("period", json!(null)),
        ("period", json!(5)),
        ("enrollments", json!({})),
        ("decommissions", json!(null)),
        ("publicKeys", json!([])),
        ("prior", json!(null)),
        ("prior", json!({"operator": op.did})),
    ] {
        let mut request = base.clone();
        request[name] = value.clone();
        assert!(call(request).is_err(), "{name} = {value}");
    }
    for name in [
        "period",
        "prior",
        "enrollments",
        "decommissions",
        "priorEnrollments",
        "publicKeys",
    ] {
        let mut request = base.clone();
        request.as_object_mut().unwrap().remove(name);
        assert!(call(request).is_err(), "{name} left out");
    }
    let mut request = base.clone();
    request["extra"] = json!(1);
    assert!(call(request).is_err());
    // A census whose commitment or digest does not match it.
    let mut request = base.clone();
    request["prior"]["commitmentDigest"] = json!("uAAAA");
    assert!(call(request).is_err());
    let mut request = base.clone();
    request["prior"]["commitment"]["cardinality"] = json!(2);
    assert!(call(request).is_err());
    let mut request = base.clone();
    request["prior"]["cardinality"] = json!(-1);
    assert!(call(request).is_err());
    assert!(call(json!({"fn": "pacing.census.unknown"})).is_err());
    assert!(call(json!({"fn": "pacing.census.buildCensus", "operator": 5, "enrollments": [], "publicKeys": {}})).is_err());
}

#[test]
fn unsigned_records_hold_what_was_asked() {
    let enrollment = unsigned_enrollment("did:web:op.example.com", "did:web:a.example.com");
    assert_eq!(
        enrollment["type"],
        json!(["VerifiableCredential", "VouchDeviceEnrollmentCredential"])
    );
    assert_eq!(enrollment["issuer"], json!("did:web:op.example.com"));
    assert_eq!(enrollment["validFrom"], json!("2026-12-01T00:00:00Z"));
    assert_eq!(
        enrollment["credentialSubject"]["deviceClass"],
        json!("accelerator")
    );
    assert_eq!(
        enrollment["credentialSubject"]["operator"],
        json!("did:web:op.example.com")
    );
    assert!(enrollment.get("proof").is_none());
    let id = enrollment["id"].as_str().unwrap();
    assert!(id.starts_with("urn:uuid:") && id.len() == 45, "{id}");
    let again = unsigned_enrollment("did:web:op.example.com", "did:web:a.example.com");
    assert_ne!(again["id"], enrollment["id"], "a fresh id each time");
    // Fractions of a second are dropped, as Python writes times.
    let answer = call(json!({
        "fn": "pacing.census.decommissionDevice", "operator": "did:web:op.example.com",
        "deviceDid": "did:web:a.example.com", "period": PERIOD, "reason": "retired",
        "validFrom": "2026-12-02T10:20:30.999Z", "id": "urn:example:1", "censusCommitment": "",
    }))
    .unwrap();
    let credential = &answer["credential"];
    assert_eq!(credential["validFrom"], json!("2026-12-02T10:20:30Z"));
    assert_eq!(credential["id"], json!("urn:example:1"));
    assert!(credential["credentialSubject"]
        .get("censusCommitment")
        .is_none());
    let base = json!({
        "fn": "pacing.census.enrollDevice", "operator": "did:web:op.example.com",
        "deviceDid": "did:web:a.example.com", "deviceId": "sn", "hardwareAttestation": {},
        "validFrom": "2026-12-01T00:00:00Z",
    });
    assert!(call(base.clone()).is_ok());
    for (name, value) in [
        ("deviceDid", json!("")),
        ("deviceId", json!(null)),
        ("hardwareAttestation", json!("x")),
        ("hardwareAttestation", json!(null)),
        ("deviceClass", json!(7)),
        ("validFrom", json!("yesterday")),
        ("validFrom", json!(null)),
        ("operator", json!("")),
        ("id", json!(5)),
        ("extra", json!(1)),
    ] {
        let mut request = base.clone();
        request[name] = value.clone();
        assert!(call(request).is_err(), "{name} = {value}");
    }
}

#[test]
fn device_dids_are_read_as_python_reads_them() {
    let op = operator(8);
    let a = enroll(&op, "did:web:a.example.com");
    let answer = call(json!({"fn": "pacing.census.censusDeviceDids",
                             "enrollments": [a, {"credentialSubject": {"id": ""}}, {"credentialSubject": null},
                                             {}, {"credentialSubject": {"id": 5}}, {"credentialSubject": {"id": "did:x"}}]}))
    .unwrap();
    assert_eq!(
        answer,
        json!({"deviceDids": ["did:web:a.example.com", "did:x"]})
    );
    for bad in [
        json!([5]),
        json!([null]),
        json!([{"credentialSubject": "s"}]),
        json!([{"credentialSubject": [1]}]),
    ] {
        assert!(
            call(json!({"fn": "pacing.census.censusDeviceDids", "enrollments": bad})).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn the_reasons_list_names_every_census_reason() {
    let answer = call(json!({"fn": "limits.reasons"})).unwrap();
    let listed: Vec<&str> = answer["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    for reason in [
        "census_mismatch",
        "duplicate_device",
        "invalid_proof",
        "operator_mismatch",
        "unknown_device",
        "wrong_period",
    ] {
        assert!(listed.contains(&reason), "{reason}");
    }
}
