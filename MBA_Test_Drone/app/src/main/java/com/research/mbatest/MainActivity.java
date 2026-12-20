package com.research.mbatest;

import android.app.Activity;
import android.os.Bundle;
import android.os.Process;
import android.util.Log;
import android.widget.TextView;

public class MainActivity extends Activity {

    private static final String TAG = "MbaTestDrone";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        long seed = System.nanoTime() ^ ((long) Process.myPid() << 32);
        int x = (int) seed;
        int y = (int) (seed >>> 32) ^ 0x13579BDF;

        String results = MbaTestDrone.runAll(x, y);
        Log.i(TAG, results);

        TextView output = findViewById(R.id.output);
        output.setText(results);
    }
}
