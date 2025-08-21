<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Validator;
use Exception;
class Authcontroller extends Controller
{
    public function register(Request $request){
        
        $validated = Validator::make($request->all(),[
            'name' => 'required|string|max:255',
            'email' => 'required|string|email|max:255|unique:users',
            'password' => 'required|string|min:6|confirmed',
        ]);

        if ($validated->fails()){
            return response()->json($validated->errors(),422);
        }

        try{

            $user = User::create(attributes: [
                'name' => $request->name,
                'email' => $request->email,
                'password' => Hash::make(value: $request->password),
            ]);

            $token = $user->createtoken('auth_token')->plainTextToken;

            // return
            return response()->json(data:[
                'access_token' => $token,
                'user' => $user
            ],status: 200);

        } catch (Exception $exception) {
            return response()->json(['error' =>$exception->getMessage()], 400);

        }
        
    }

    //login
    public function login(Request $request){

        $validated = Validator::make($request->all(),[            
            'email' => 'required|string|email',
            'password' => 'required|string|min:6',
        ]);

        if ($validated->fails()){
            return response()->json($validated->errors(),422);
        }

        $credentials = ['email' => $request->email, 'password'=> $request->password];
        
        try {

            if (!auth()->attempt($credentials)){
                return response()->json(['error' => 'Invalid credentials'],422);
            }

            $user = user::where('email',$request->email)->firstorfail();
 
            $token = $user->createToken('auth_token')->plainTextToken;
            //return
            return response()->json(data:[
                'access_token' => $token,
                'user' => $user
            ],status: 200);

        } catch (Exception $ex) {
            return response()->json($ex->getMessage(),422);
        }
    }

    //logout
    public function logout(Request $request){
        $request->user()->currentAccessToken()->delete();

        return response()->json([
            'message' => 'user has been logged out successfully'
        ],200);
    }

}