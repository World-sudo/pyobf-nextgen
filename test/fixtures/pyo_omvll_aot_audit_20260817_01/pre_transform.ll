; ModuleID = '/src/pyo_omvll_aot_fixture.c'
source_filename = "/src/pyo_omvll_aot_fixture.c"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32"
target triple = "aarch64-unknown-linux-android24"

; Function Attrs: noinline nounwind uwtable
define hidden i32 @pyo_aot_tx_fixture(i32 noundef %0) local_unnamed_addr #0 {
  %2 = tail call i32 @pyo_aot_static_step(ptr noundef null) #2
  %3 = icmp sgt i32 %0, 7
  %4 = sub i32 0, %0
  %5 = select i1 %3, i32 %0, i32 %4
  %6 = add i32 %2, %5
  ret i32 %6
}

declare i32 @pyo_aot_static_step(ptr noundef) local_unnamed_addr #1

attributes #0 = { noinline nounwind uwtable "frame-pointer"="non-leaf" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="generic" "target-features"="+fix-cortex-a53-835769,+fp-armv8,+neon,+outline-atomics,+v8a" }
attributes #1 = { "frame-pointer"="non-leaf" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="generic" "target-features"="+fix-cortex-a53-835769,+fp-armv8,+neon,+outline-atomics,+v8a" }
attributes #2 = { nounwind }

!llvm.module.flags = !{!0, !1, !2, !3}
!llvm.ident = !{!4}

!0 = !{i32 1, !"wchar_size", i32 4}
!1 = !{i32 8, !"PIC Level", i32 2}
!2 = !{i32 7, !"uwtable", i32 2}
!3 = !{i32 7, !"frame-pointer", i32 1}
!4 = !{!"Android (dev, -pgo, -bolt, -lto, -mlgo, based on r563880c) clang version 21.0.0 (https://android.googlesource.com/toolchain/llvm-project 5e96669f06077099aa41290cdb4c5e6fa0f59349)"}
